import { tr } from "./language.js";
// Today (UI-SPEC §5.5, derived per §6), the certificate (§5.6), the
// moments and the card (§5.7), and the parts the other screens share: the
// machine named by its OS (call 10), the lifecycle, the seal, the glance
// cards. Every number comes from the local API; nothing is invented.

import { dayLine, chainDayOf, chainBar, chainPending, chainCatchingUp, ownAgrees, rosterOf, todaySteps } from "./dayline.js";
import { appTalks, tellApp, appSaysSaves, whenAppSaved, h, icon, rich, fmt, pct, ord, plural, short, tdhShort, keyCode, dayDate, dayRel, here, hereUtc, hhmm, hhmmUtc, spanHere, DAY, btn, cmdline, store, copyText, phase, opClass, localDay, localTimeShown, whenHere, relDay, relAt, hereFrom, nb, localDate, shellWord, howBox, helpHref, helpLink, sendChecked, isoDate, nothingToDo, bridgesHow, shortTime, getJson } from "./lib.js";
import { whatsNewCard, autoLastCard } from "./notes.js";
import { keyNameOf } from "./lib.js";
import { rootName, rosetteSvg, keycode } from "./picture.js";
import { quilt, bar, meter, meterTotals, share, working, drawWords, markWords, tdhNeeded, SEEN } from "./shield.js";
import { ringFig } from "./ring.js";

// The release's own facts (UI-SPEC "Facts"): it bundles its build day's
// public totals, so Welcome and release night show something true without
// loading anything remote.
export const BUNDLED = { day: 20765, tdh: 2138433539, accounts: 10272 };
// A release reads no Ethereum block from the fork horizon in force: the
// 6529 chain's rule (ethKnownUntil), else Fri 15 Jan 2027, the release's
// own date. The node says the one in force (StatusSnapshot.update_by_unix);
// this is the release's date for a node that doesn't (updateBy). No page line says it: past it the daily signatures
// stop (signsNoMore), and from 48 hours before it, with a newer release
// listed, the node's own alert says it (horizonAlert).
export const FORK_HORIZON = 1799971200;
export const FORK_DAY = 20833;
// Mainnet's first day (UI-SPEC: "the network's first day is Sun 1 Nov,
// day 20,758"). The network's day one is a fact of the release, never the
// earliest certificate one node happens to hold: a validator that joins
// later holds none from day one, and its own first certificate is not the
// network's.
export const MAINNET_FIRST_DAY = 20758;
// Where a holder reports a problem, one place for every screen ("where the release notes say" named notes nobody had seen).
export const REPORT_PAGE = "6529.io/validator";
// Where on that page ("report it as 6529.io/validator
// says" left readers asking where): its "Report a problem" section.
export const REPORT_WHERE = `under “Report a problem” on ${REPORT_PAGE}`;
// "Report a problem": the download page's "Send feedback" section, which
// leads on to the wave where problems are reported (the repo's content
// check, scripts/scrub_check.py, keeps wave links out of the code). In the
// app's window (rc.8), its Log view and its own report, which the holder
// reads whole before anything leaves (crates/app report.rs; 9 Nov:
// Help and the Tor card link both). The page's second link off this
// machine, allowed only here (assets.rs).
export function reportProblem(S, cls = "") {
  if (appTalks(S)) return h("span", { class: cls || null }, h("button.linkbtn", { type: "button", onclick: () => tellApp("show-log") }, tr("Show the log")), " or ", h("button.linkbtn", { type: "button", onclick: () => tellApp("report-problem") }, tr("report a problem")), ". You see the whole report before you post it.");
  return h("span", { class: cls || null }, "To report a problem, use ", h("a", { href: "https://6529.io/validator#send-feedback", rel: "noopener noreferrer", target: "_blank" }, "Send feedback"), " on 6529.io/validator.");
}
// The Tor report (rc.10: "automatic diagnostics" for Tor,
// with Copy on the page): the node's plain text of each way into Tor it
// tried this round, the Ethereum servers it asked and the clock, already
// without addresses (node-api diagnose.rs). The node adds it to the status
// once Tor hasn't connected for 10 minutes (tor.report); before that, or
// in Settings, one press makes it (GET /api/v1/diagnose/tor). Shown as it
// is, never reflowed; its lines are data a helper reads, not the page's
// words (docs/ui-words.md). In a fold: the Tor screens are at their 120
// words, and its summary takes the place of the problem line's.
export const TOR_REPORT_TELL = "Copy it and paste it where you ask for help, such as Send feedback on 6529.io/validator. It has no addresses.";
export function torReportText(S) {
  const auto = S.status && S.status.tor && S.status.tor.report;
  if (auto && auto.text) return { text: auto.text, made: auto.made_unix, automatic: true };
  const m = S.torReport;
  return m && m.text ? { text: m.text, made: m.made_unix, automatic: false } : null;
}
export async function makeTorReport(S, A) {
  if (S.torReportBusy) return;
  S.torReportBusy = true;
  S.torReport = null;
  A.rerender();
  try {
    const r = await getJson("/api/v1/diagnose/tor");
    S.torReport = r && typeof r.text === "string" ? { text: r.text, made_unix: r.made_unix } : { failed: "none" };
  } catch (e) {
    // 404: a release or a test server without it
    S.torReport = { failed: e && e.status === 404 ? "none" : "error" };
  }
  S.torReportBusy = false;
  A.rerender();
}
export function torReportBody(S, A) {
  const r = torReportText(S);
  const m = S.torReport;
  if (!r) {
    return [h("p.small", tr("It lists each way into Tor tried this round, the Ethereum servers asked and the clock, without addresses.")),
      h("div.btns.mt12", btn(S.torReportBusy ? tr("Making the report…") : tr("Make the report"), { cls: "btn-sm btn-ghost", disabled: !!S.torReportBusy, on: () => makeTorReport(S, A) })),
      m && m.failed ? h("p.small.dim.mt8", { role: "status" }, m.failed === "none" ? tr`This validator can't make one. Its release is older than ${"0.1.0-rc.10"}.` : tr("It didn't answer. Try again in a minute.")) : null];
  }
  // Ghost: the screen's one primary button is its own (Add bridges).
  const copy = h("button.btn.btn-sm.btn-ghost", { type: "button", onclick: async (e) => {
    const b = e.currentTarget;
    const ok = await copyText(r.text);
    b.lastChild.textContent = ok ? tr("Copied") : tr("Select the text below and copy it");
  } }, icon("copy", ""), h("span", tr("Copy the report")));
  return [h("p.small", r.automatic ? tr`Tor hasn't connected for 10 minutes, so the validator made this report. ${TOR_REPORT_TELL}` : TOR_REPORT_TELL),
    h("div.btns.mt12", copy, r.automatic ? null : btn(tr("Make it again"), { cls: "btn-sm btn-quiet", on: () => makeTorReport(S, A) })),
    h("pre.torreport.mt12", { "data-words": "data", tabindex: "0", "aria-label": tr("The Tor report") }, r.text)];
}
// The fold on the Tor screens, in the problem line's place in a browser
// (the app's own report carries the Tor report: crates/app report.rs).
export function torReportFold(S, A) {
  const r = torReportText(S);
  return h("details.ways.torrep.mt16", { "data-key": "torreport" },
    h("summary", r ? tr("To report a problem, copy the Tor report.") : tr("To report a problem, make a Tor report.")),
    h("div.mt12", torReportBody(S, A)));
}

// A day signed by fewer than six accounts, where no limit applies (P53
// §6.3), in one set of words for Today, Network and the peak ("so it holds all of the day's weight" read as one person
// deciding). The limit came from nowhere. "one account can decide a day" was the opposite of the point,
// and the reason, that the limit starts at six (P53 §6.3), wasn't joined
// to it. The limit counts the accounts on the day's list, so "take part".
// "one whale decides" and "an excuse" from four readers,
// so these words sit behind the ring's How? only, never in a lede.
// "Nothing uses the result yet" is gone: the 6529 chain weighs its votes
// by the daily TDH (14 Nov).
export const FEW_EXPECTED = "";
// "a limit on what?". The two accounts the 6529 Network
// holds (D148, D149) have none: "which two, and how
// does an account belong to the network?", where every other "network" on
// the page is the validators'.
export const CAP_STARTS = "Once six or more identities take part, no identity counts above 19.99% of the counted TDH, except 6529Research and the 6529 Network Museum, which hold the 6529 Network's own collection.";
export const FEW_DECIDE = "Until six identities take part, one large identity can outweigh the rest.";
// The ring's How? on a day fewer than six accounts signed: FEW_DECIDE and
// the limit, in the 35 words a How? holds (docs/ui-words.md).
export const FEW_HOW = `${FEW_DECIDE} From six on, every identity but the 6529 Network's two counts at most 19.99%.`;
export const FEW_ACCOUNTS = `${FEW_DECIDE} ${CAP_STARTS}`;
// The same with the count and the day: "1 account signed day one." first
// ("so it decided the day alone" read as one person
// deciding).
export function fewDecide(n, dayWords) {
  return `${plural(n, "identity", "identities")} signed ${dayWords}. ${FEW_DECIDE} ${CAP_STARTS}`;
}
// The TDH a day's share is of: on the network's day one, which had no day
// before, the TDH of the accounts that signed it (P53 §6.2: "the TDH that voted the day before" on a day with no day before).
// Every other day's is the counted TDH, W (2026-11-02: the
// TDH that voted the day before was the wrong rule), and COUNTED_RULE is
// what it is (P53 §6.1-6.2; protocol lease.rs).
export const baseWords = (dayOne) => (dayOne ? "the TDH that took part" : "the counted TDH");
// The same rule as a sentence of its own, for the How? folds that no longer
// say "counted TDH" (1 Dec).
export const TDH_THAT_COUNTS = "An identity's TDH from the day before counts if it signed that day or the week before.";
export const COUNTED_RULE = "the TDH, from the day before, of identities that signed that day or the 7 days before";
// The signing record's alert and Today's state, in one set of words: what
// is missing, when that happens, what to do, and what is safe (4 and 5: "signing record" was jargon, nothing said the NFTs
// were safe, and readers feared causing it by accident).
// "I could break it by moving a folder": what it does
// first, then when that happens, then the fix and what is safe.
export const SIGNER_STATE_TITLE = "This key's signing record is missing.";
// Never "or the folder is moved", since moving
// the whole folder keeps the record (node signer.rs).
const SIGNER_STATE_WHY = "That happens when an old copy of the validator's folder is put back.";
export const SIGNER_STATE_WORDS = `This key's signing record is missing, so to be safe it won't sign again. ${SIGNER_STATE_WHY} A new key takes one wallet signature. Your NFTs and funds are safe.`;
// An authorization the day's list doesn't count (KeyView.standing
// NOT_COUNTED, node standing.rs): from a wallet the node knows holds no TDH
// (its NO_TDH alert, driver.rs), or replaced by a
// newer one from another wallet of the account. One set of words for
// Today, Keys and History (it
// showed as authorized).
// The button says Sign again, so the sentence doesn't (14 Nov).
const SIGN_AGAIN = "Another wallet in your identity can sign it.";
// What a week without a signature does, and what never changes (P53 §6.2,
// D157: "the daily list" was never explained, and
// readers asked whether it costs them TDH). One set of words for Today,
// History, Leave and the pause.
// Where the history is checked, said the same on Today and the peak
//: the checkpoint the release carries, or a
// newer one in 6529's signed release list (node.rs history_checkpoints,
// D156), which anyone can rebuild from Ethereum (protocol checkpoint.rs).
// "6529 signs that day into each release and into its
// release list" took all five readers two or three reads: what the check
// does for them, once. The record is the release's own checkpoint or one
// in 6529's signed release list (node.rs history_checkpoints).
export const CHECKPOINT_WORDS = "It takes the history only if it matches a record of an agreed day that 6529 signed, so a false history is refused.";
// "which counts the same day", the same day as what?
// And "your TDH never changes" read as untrue, since TDH grows each day.
export const WEEK_WORDS = "If no key of yours signs for 7 days in a row, your identity stops counting toward agreement. It counts again from the day it next signs. The validator never changes your TDH.";
export const NO_TDH_WORDS = `Your authorization came from a wallet with no TDH, so it doesn't count. ${SIGN_AGAIN}`;
// Today's lede under "Your authorization doesn't count today.", the cause
// known or not.
const NO_TDH_LEDE = `It came from a wallet with no TDH. ${SIGN_AGAIN}`;
const NOT_COUNTED_LEDE = "Most often the wallet that signed holds no TDH. Use a wallet of the identity that holds your TDH.";
// The other cause, behind the state's How? (lean).
const NOT_COUNTED_HOW = "Sometimes another wallet in your identity signed a newer authorization without this key. Then sign again with a wallet in your identity, listing this key.";
export const noTdh = (S) => ((S.status && S.status.alerts) || []).some((a) => a.code === "NO_TDH" && noteAbout(S, a, S.status.keys[0]));
// rc.26: a note about a key not counting (NO_TDH, NOT_COUNTED) names its key
// and the wallet whose authorization it read (Alert.keys); one from an older
// node names none, and is about this computer's key.
export const noteKeys = (S, al) => {
  const ks = (S.status && S.status.keys) || [];
  const named = (al.keys || []).map((x) => ({ key: ks.find((k) => String(k.key.key_id).toLowerCase() === String(x.key_id).toLowerCase()) || null, key_id: x.key_id, wallet: x.wallet }));
  return named.length ? named : ks[0] ? [{ key: ks[0], key_id: ks[0].key.key_id, wallet: null }] : [];
};
const noteAbout = (S, al, k) => !!k && noteKeys(S, al).some((x) => x.key === k);
// Whether such a note still asks for a signature: a key it names is still
// this computer's, counts neither today nor from a later day, and isn't
// listed only by wallets that left the account (Keys retires that one).
export const noteOpen = (S, al) => noteKeys(S, al).some((x) => needsSignature(x.key));
// rc.26: a key of this computer that waits for a signature: authorized,
// not counted today (NOT_COUNTED), and listed by an authorization of this
// computer's accounts (never KeyView.unlisted: Keys retires that one).
// History's Sign again and Authorize's nothing-to-sign read this one rule.
export const needsSignature = (k) => !!(k && k.standing === "NOT_COUNTED" && !k.granted_for && !k.departed_only && !k.unlisted);
// The note in words, its key and wallet named where the node names them.
export function noteText(S, al) {
  if (!(al.keys && al.keys.length)) return al.code === "NO_TDH" ? NO_TDH_WORDS : null;
  const [x] = noteKeys(S, al);
  const code = x.key ? keyCode(x.key.key.pubkey) : short(x.key_id);
  const w = short(x.wallet);
  const noTdh = al.code === "NO_TDH";
  if (noteOpen(S, al)) {
    return noTdh ? `**Key ${code}'s authorization doesn't count.** It came from ${w}, which holds no TDH. ${SIGN_AGAIN}`
      : `**Key ${code}'s authorization from ${w} doesn't count.** A newer one from another wallet in your identity replaced it, or another identity lists the same key.`;
  }
  // Past: the key counts now, was retired, or no authorization of the
  // account lists it any more (only a wallet that left, or replaced).
  const counts = x.key && (x.key.granted_for || x.key.standing === "AUTHORIZED" || x.key.standing === "AUTHORIZED_LATER");
  const now = !x.key ? "The key is retired now." : counts ? "It counts now."
    : x.key.departed_only ? "Only an old authorization from a wallet that left your identity lists it now. Keys can retire it."
    : x.key.unlisted ? "Your identity's authorization no longer lists it. Keys can retire it." : "It needs no new signature.";
  return tr`Key ${code}'s authorization from ${w} didn't count${noTdh ? ", as that wallet held no TDH" : ""}. ${now}`;
}
// rc.27 (node-api other_keys.rs, OTHER_KEY_STOPPED): one of the account's
// keys on another computer stopped signing: the alert is about the last day
// it is known to have signed. The node names it by its key code; the page
// by the name the holder gave it here (Keys' Rename), else its key code,
// else its short ID. The keys that stopped after one day are one alert.
function otherKeyName(S, id) {
  // 0.31.7: every account's keys on other computers, not only the shown
  // account's (family.js lens family.accountKeys), so History names a key
  // of another account here too.
  const all = (S && S.family && S.family.accountKeys) || (S && S.keys && S.keys.account_keys) || [];
  const k = all.find((a) => sameId(a.key_id, id));
  const pk = k && k.pubkey;
  return (pk && keyNameOf(S, pk)) || (pk ? keyCode(pk) : short(id));
}
const andList = (xs) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);
// 0.31.7, the family pack: the account a wallet is in, as the switch names
// it (family.js nameOf): the name typed for it here, by any of its wallets,
// else its short address.
const sameW = (a, b) => String(a || "").toLowerCase() === String(b || "").toLowerCase();
export function accountWord(S, wallet) {
  const a = ((S && S.status && S.status.accounts) || []).find((x) => [x.address, ...(x.wallets || [])].some((w) => sameW(w, wallet)));
  const kept = (S && S.session && S.session.account_names) || {};
  const n = (a ? [a.address, ...(a.wallets || [])] : [wallet]).map((w) => kept[String(w).toLowerCase()]).find(Boolean);
  return n || short(a ? a.address : wallet);
}
// History's row: the node's words, bold, with the key's name here; on a
// computer with two or more accounts, each key's account (its alert key's
// wallet's), named once where they are all one's (0.31.7).
export const statusTarget = (status) => status === "need" ? "/history#needs-you" : "/history";

export function otherKeyStoppedText(S, al) {
  const ks = al.keys || [];
  const ids = ks.map((k) => k.key_id);
  if (!ids.length || al.cycle_day == null) return al.message ? String(al.message) : tr("One of your validators on another computer stopped signing.");
  let names = ids.map((id) => otherKeyName(S, id));
  if (((S && S.status && S.status.accounts) || []).length >= 2) {
    const of = ks.map((k) => accountWord(S, k.wallet));
    const one = of.every((x) => x === of[0]);
    names = names.map((n, i) => (!one || i === names.length - 1 ? `${n} for ${of[i]}` : n));
  }
  const since = dayDate(al.cycle_day);
  return names.length === 1 ? `**Your validator ${names[0]} on another computer has no newer signature here than ${since}.**`
    : `**Your validators ${andList(names)} on other computers have no newer signatures here than ${since}.**`;
}
// Keys' row of that key, under its days, short. From the open alerts and,
// where History read them, the acknowledged ones too.
export function otherKeyStoppedLine(S, id) {
  const all = [...((S && S.alerts) || []), ...((S && S.status && S.status.alerts) || [])];
  const al = all.find((a) => a.code === "OTHER_KEY_STOPPED" && a.cycle_day != null && (a.keys || []).some((k) => sameId(k.key_id, id)));
  return al ? h("p.small.bad.mt8.keystopped", tr`Last signature seen here on ${dayDate(al.cycle_day)}.`) : null;
}
// Why this computer's authorization isn't on today's list, as the node
// says it (rc.10: "says why and when it will count";
// KeyView.authorization_note, node-api NOTE_*): the wallet that signed
// joined its account after the cutoff today's list uses (it counts from
// the next day, standing AUTHORIZED_LATER); it holds no TDH, in no account
// or with its consolidation unfinished (one transaction missing can't be
// told apart, so it is named as a cause); its account already has the
// most wallets one can hold; or a newer authorization of the account
// leaves the key out. An older node sends none: the words before.
// From the standing-limit fix (tdh-v1.5) the note also says by_identity,
// false when the day groups wallets by consolidation, and max_wallets. A
// node before it sends neither, and from 1 December it groups them by the
// chain's identities too (account.rs membership_day), so only false means
// a consolidation day.
export const authNote = (me) => (me && me.authorization_note && me.authorization_note.why ? me.authorization_note : null);
// Where a wallet with no TDH may still count, by the day's grouping: on an
// identity day, or from a node that doesn't say, by joining the identity;
// on a consolidation day, once its two-way consolidation is finished. A
// wallet that joined lately counts once the next TDH is in (rc.26: never
// only "isn't finished", which the page can't know).
export const NOT_IN_IDENTITY_HOW = ["If it's in your identity", "If it joined your identity lately, it counts once today's TDH is in, with nothing to sign. If not, add it on Identity. It counts from the next day's TDH."];
export const NOT_CONSOLIDATED_HOW = ["If it's consolidated with yours", "If it joined your consolidation lately, it counts once today's TDH is in, with nothing to sign. Otherwise, check that every pair of wallets confirmed the link in both directions."];
// The not-counted states' lede and How?: [lede, how summary, how text].
export function noteWords(note) {
  if (!note) return null;
  const w = short(note.wallet);
  if (note.why === "NOT_IN_ACCOUNT") return [tr`The wallet that signed, ${w}, holds no TDH. Sign again with one that does.`, ...(note.by_identity === false ? NOT_CONSOLIDATED_HOW : NOT_IN_IDENTITY_HOW)];
  // No limit named (30 Nov): the node's follows the day's
  // grouping (max_wallets, 4 or 16), so the words hold whatever it is.
  if (note.why === "ACCOUNT_FULL") return [tr`${w} isn't in your identity. Sign again with one of its wallets.`, null, null];
  if (note.why === "REPLACED") return [tr("A newer authorization leaves this key out, or another identity lists it. Sign again from your identity."), null, null];
  return null;
}
// The day a new signature counts from: tomorrow, said by its date.
const signAgainWhen = (S) => `Signed again today, it counts from ${dayDate(S.status.today + 1)}.`;
// Why the first signature waits for that day, when the node says why.
export function noteWhy(S, note) {
  if (!note || note.why !== "JOINED_AFTER_CUTOFF") return null;
  const cut = note.cutoff_day != null ? `${dayDate(note.cutoff_day)}'s cutoff, which today's list of signers uses` : "the cutoff today's list of signers uses";
  return tr`The wallet that signed, ${short(note.wallet)}, joined your identity after ${cut}${note.counts_from_day != null ? `, so it counts from ${dayDate(note.counts_from_day)}` : ""}.`;
}

// ---------------------------------------------------------------- the machine, named by its OS
// Tor off, as a line [class, icon, words] (P53 §15.2 step 3): a warning on
// a home machine, whose address it gives away; the plain fact in a data
// center, which runs without Tor by default (rack mode, D146).
export function torOff(st) {
  return st.mode === "rack" ? ["calm", "onion", "Tor is off, as usual in a data center, so other validators and servers see this server's address"]
    : ["bad", "alert", "Tor is off, so other validators and the servers it reads from see this computer's address"];
}

// ---------------------------------------------------------------- Tor, as the node is doing it (B118, B119)
// One model of Tor for every screen: connecting, trying the ways into Tor
// by itself (Tor's relays, then each bridge the release carries, in the
// order the node lists them), blocked with what it saw, connected (through
// a bridge or not), or not used on this network because the holder chose
// "Connect without Tor on this network". The fields are TorView's
// (attempts, or trying and tried; reason, since_unix, next_try_unix, via,
// without_tor_here, network_name); an older node
// sends none of them, and then the words are the ones it had.
//
// The rule for these screens (docs/ui-words.md, "When Tor can't
// connect"): say what the validator saw ("Tor's relays: timed out") and
// general advice of the kind Tor's own troubleshooting gives, one line
// each; never a product's name, a guessed cause for this holder, or "ask
// your IT team".
export const TOR_WAYS = { relays: "Tor's relays", webtunnel: "WebTunnel", snowflake: "Snowflake", obfs4: "obfs4", configured: "your own bridges", moat: "Other bridges from the Tor Project" };
// What Tor is doing for this computer now: the node's one answer
// (StatusSnapshot tor.use, node_api::display), never rebuilt here from
// tor.state, tor.enabled or without_tor_here (inventory D3: about 75 such
// tests disagreed). The groups are the node's (display CARRIES, STUCK,
// HOLDER_CAN_ACT); the tray reads the same.
export const torUse = (st) => {
  const u = st && st.tor && st.tor.use;
  if (!u && st && st.tor) missingField("tor.use");
  return u || "OFF";
};
// A field every node of this release sends, missing: said once in the
// console, so a test or a mixed install shows it instead of quietly
// reading "off".
const MISSING = new Set();
// `instead`: what the page reads in its place, for a field another
// branch adds (build_kind, the join's peer fields) until it lands.
export function missingField(name, instead) {
  if (MISSING.has(name) || typeof console === "undefined") return;
  MISSING.add(name);
  console.warn(instead ? `status: ${name} is missing; reading ${instead} instead` : `status: ${name} is missing; the node of this page always sends it`);
}
// Tor carries this computer's traffic now: the only time a screen says
// something goes "through Tor". Not in a data center: its Tor serves its
// onion service, and it reaches peers over the open internet.
export const torCarries = (st) => torUse(st) === "READY" && !!st && st.mode !== "rack";
// Tor is the way out here and isn't getting through: what tor.state
// BLOCKED meant, apart from relay fallback, where the peers get through.
export const TOR_STUCK = ["BLOCKED", "FAILED", "LOST", "OFFLINE", "PORTAL", "PROXY_DOWN"];
export const torStuck = (st) => TOR_STUCK.includes(torUse(st));
// Tor is starting or trying a way in, within its first 90 s.
export const torConnecting = (st) => torUse(st) === "CONNECTING";
// Tor is this computer's way out on this network, connected or not: words
// about the setting ("Home, through Tor"), never about traffic now.
export const torIsTheWay = (st) => !["OFF", "OFF_HERE", "RELAYS"].includes(torUse(st)) && !!st && st.mode !== "rack";
// What a home over Tor shows to whom (the scope of 13 Nov,
// replacing D164(d)'s "but not which account"). The size and timing of
// what it sends show a 6529 node, and its blocks and transfers show the
// account: a block names its proposer, and a transfer its sender when it
// lands. Its votes don't since rc.18: one padded frame of the same size
// goes every slot, its vote or a dummy (D164(a)).
export const TOR_SEES = "Over Tor, your internet provider, the network you're on and the Tor relay your validator connects through can tell that a 6529 validator runs here. From the blocks it makes and the transfers it sends, they can tell which identity it is. Other validators see the identity but not where it runs.";
// A home Bootstrap (Help new validators find the network) sends its own
// votes as they are, not padded (node-net network.rs pads_own_votes): its
// votes show the account too.
export const TOR_SEES_BOOTSTRAP = "Over Tor, your internet provider, the network you're on and the Tor relay your validator connects through can tell that a 6529 validator runs here. From its votes, the blocks it makes and the transfers it sends, they can tell which identity it is. Other validators see the identity but not where it runs.";
// W10 (13 Nov): with Hide which blocks are mine on ([tor]
// hide_block_turns, net.hide_block_turns), a message the size of a full
// block goes every slot too, its block or padding, so neither its votes
// nor its blocks stand out by size or count; its transfers still can. What
// it doesn't hide (p2p chain/home_block.rs): when blocks come in, its own
// a round trip after its message in its turn. The line says only that
// much (15 Nov). A Bootstrap pads neither, so its line stays
// TOR_SEES_BOOTSTRAP.
export const TOR_SEES_HIDDEN = "Over Tor, your internet provider, the network you're on and the Tor relay your validator connects through can tell that a 6529 validator runs here. They can't tell its votes and blocks from padding by their size or count, but may still guess from when blocks come in. The transfers it sends can still show the identity. Other validators see the identity but not where it runs.";
// "Hidden" only while every own block since the setting was turned on went
// out padded: one sent as it was (late, or no peer took the message) shows
// the account for good, so the node keeps the count across starts
// (net.turns_shown, dropped at a start with the setting off).
export const torSees = (st) => {
  const n = (st && st.net) || {};
  // Padding runs only where Tor is the way out (hideApplies, below).
  return n.bootstrap_service ? TOR_SEES_BOOTSTRAP : n.hide_block_turns && !n.turns_shown && hideApplies(st) ? TOR_SEES_HIDDEN : TOR_SEES;
};
// W10: how many own blocks went out without padding while Hide which
// blocks are mine was in force, since it was turned on; 0 when off.
export const blocksShown = (st) => {
  const n = (st && st.net) || {};
  return n.hide_block_turns && n.turns_shown > 0 ? n.turns_shown : 0;
};
// W10: what Hide which blocks are mine adds to the upload a day, in bytes,
// and, counted the same way, at most to the download when blocks are full
// (two more full copies a slot on Tor's wire; 14 Nov),
// at rule version 1's blockMaxHomeBytes (16,384): per copy, 34 Tor cells
// of 514 bytes (yamux cuts the 16,388-byte frame at 16 KiB, so its last 4
// bytes take a cell of their own), two copies every 30 s slot, 2,880 slots
// a day. The page says it when the node doesn't: no chain view here, or
// its hide_block_turns_upload 0.
export const HIDE_UPLOAD_V1 = 34 * 514 * 2 * 2880; // 100,661,760
// Bytes in two significant figures: "100 MB", "150 MB", "1.2 GB".
export function aboutBytes(b) {
  const two = (x) => Number(x.toPrecision(2));
  const mb = two(b / 1e6);
  return mb >= 1000 ? `${two(b / 1e9)} GB` : `${mb} MB`;
}
// That upload as the node works it out from the rule in force (GET
// /api/v1/chain hide_block_turns_upload), so a larger blockMaxHomeBytes
// moves it: "100 MB".
export const hideUpload = (S) => aboutBytes(Number(S && S.chain && S.chain.hide_block_turns_upload) || HIDE_UPLOAD_V1);
// Whether Hide which blocks are mine does anything on this computer: at a
// home whose way out is Tor, not a Bootstrap (node-net pads_own_blocks).
export const hideApplies = (st) => torIsTheWay(st) && !(st && st.net && st.net.bootstrap_service);
export const HIDE_NEEDS_TOR = "Does nothing here: it needs Tor as the way out.";
export const HIDE_ON_BOOTSTRAP = "Does nothing here: a computer that helps new validators join sends its messages as they are.";
export const hideDoesNothing = (st) => (st && st.net && st.net.bootstrap_service ? HIDE_ON_BOOTSTRAP : HIDE_NEEDS_TOR);
// W10: the privacy page's words on Hide which blocks are mine, after
// torSees: what it does and costs while off; its cost while on, torSees then
// saying what it does; on but where Tor isn't the way out, that it does
// nothing; once blocks went out without padding since it was turned on, how
// many, which someone watching could tell were yours; on a Bootstrap, that
// it does nothing.
export const hidePrivacyWords = (S) => {
  // A Bootstrap sends its votes and blocks as they are, which the paragraph
  // says next: the setting does nothing there.
  if (S && S.status && S.status.net && S.status.net.bootstrap_service) return tr("Hide which blocks are mine does nothing on this computer.");
  const n = blocksShown(S && S.status);
  const on = !!(S && S.status && S.status.net && S.status.net.hide_block_turns);
  return on && !hideApplies(S.status)
    ? tr(`Hide which blocks are mine is on, but it does nothing here: it needs Tor as the way out.`)
    : n === 0 && on
    ? tr`Hide which blocks are mine, which pads your blocks, adds about ${hideUpload(S)} a day to your upload. It's on.`
    : n === 0
    ? tr`With Hide which blocks are mine on, someone watching your connection can't tell your blocks from padding by their size or count, as with your votes. They may still guess from when blocks come in. It adds about ${hideUpload(S)} a day to your upload. It's off by default. Turn it on in Settings › Privacy.`
    : !S.status.net.turns_shown_last_unix
      ? tr("Hide which blocks are mine is on, but this validator couldn't read its record of blocks that went out without padding, so it doesn't say your blocks are hidden.")
    : n === 1
      ? tr("Hide which blocks are mine is on, but 1 of your blocks went out without padding since you turned it on, so someone watching your connection could tell that block was yours.")
      : tr`Hide which blocks are mine is on, but ${fmt(n)} of your blocks went out without padding since you turned it on, so someone watching your connection could tell those blocks were yours.`;
};
// W10: what Settings says under Hide which blocks are mine once `n` own
// blocks went out without padding since it was turned on, the last seen at
// `last` (Unix seconds). No time: the node couldn't read its record, which
// then counts 1 (node-net turns_shown.rs), and the page says so.
export function hideShownWords(n, last) {
  if (!last) return tr("This validator couldn't read its record of blocks that went out without padding, so it no longer says your blocks are hidden.");
  const when = `, ${n === 1 ? "on" : "the last on"} ${localDate(last)}`;
  return n === 1
    ? tr`Since you turned this on, 1 of your blocks went out without padding${when}, so someone watching your connection could tell it was yours.`
    : tr`Since you turned this on, ${fmt(n)} of your blocks went out without padding${when}, so someone watching your connection could tell they were yours.`;
}
// A slot in seconds, as the message goes once a slot: the chain view's,
// else rule version 1's 30.
export const slotSeconds = (S) => Math.round((Number(S && S.chain && S.chain.slot_ms) || 30000) / 1000);
// Why Tor isn't getting through, in a few words, for each stuck value.
const TOR_STUCK_WORDS = {
  BLOCKED: "Tor is blocked on this network",
  FAILED: "Tor is blocked on this network",
  LOST: "Tor stopped working on this network",
  OFFLINE: "No internet connection",
  PORTAL: "This network wants a browser sign-in first",
  PROXY_DOWN: "The proxy for Tor isn't answering",
};
export const torStuckWords = (st) => TOR_STUCK_WORDS[torUse(st)] || null;
// Tor can't get in on this network (blocked, or every way failed), as
// against a loss after it was connected, or no internet.
export const torBlockedHere = (st) => torUse(st) === "BLOCKED" || torUse(st) === "FAILED";
export function torWay(S) {
  const st = S.status;
  const t = (st && st.tor) || {};
  const now = S.now ? S.now() : st.now_unix;
  const pct = /(\d+)%/.exec(String(t.progress || ""));
  // Each way with its result, in the node's order (TorView.attempts), else
  // built from trying and tried: the ways that failed, then the one it
  // tries now.
  const att = Array.isArray(t.attempts) && t.attempts.length ? t.attempts
    : [...(Array.isArray(t.tried) ? t.tried : []).map((way) => ({ way, state: "failed" })), ...(t.trying ? [{ way: t.trying, state: "trying", since_unix: t.since_unix }] : [])];
  const tryingNow = att.find((a) => a.state === "trying");
  const since = tryingNow && tryingNow.since_unix != null ? tryingNow.since_unix : t.since_unix;
  const use = torUse(st);
  return {
    attempts: att.map((a) => ({ ...a, secs: a.since_unix != null && now != null ? Math.max(0, (a.ended_unix ?? now) - a.since_unix) : null })),
    next: t.next_try_unix != null && now != null ? Math.max(0, t.next_try_unix - now) : null,
    use,
    // Tor is the way out here, connected or not.
    on: torIsTheWay(st),
    // Not getting through, still trying or done with a round.
    blocked: use === "BLOCKED" || use === "FAILED" || use === "LOST",
    connecting: use === "CONNECTING",
    ready: use === "READY",
    // Connected on this network, then it stopped carrying traffic.
    lost: use === "LOST",
    // Peers go through the configured relays (p2p.relays) for this run.
    relays: use === "RELAYS",
    // The holder chose to connect without Tor on this network (never by
    // itself): Tor is used again on any other network.
    direct: use === "OFF_HERE",
    // The node can do it: it reports the field at all.
    canDirect: Object.prototype.hasOwnProperty.call(t, "without_tor_here"),
    // The node tries bridges by itself: it reports its ways at all.
    canBridges: Object.prototype.hasOwnProperty.call(t, "attempts") || Object.prototype.hasOwnProperty.call(t, "trying"),
    trying: tryingNow ? tryingNow.way : null,
    tried: att.filter((a) => a.state === "failed").map((a) => a.way),
    // Every way it has failed this round, and none is being tried: then,
    // and only then, something needs the holder.
    allFailed: use === "FAILED",
    reason: t.reason || null,
    secs: since != null && now != null ? Math.max(0, now - since) : null,
    via: t.via || null,
    network: t.network_name || null,
    // Before any way into Tor: no internet at all, or a
    // network that wants a browser sign-in first. The ladder waits.
    offline: use === "OFFLINE",
    portal: use === "PORTAL",
    // rc.13: Tor through a proxy program on this computer,
    // only by the holder's choice. The one it goes through, this
    // computer's own, and the proxy not answering (tor.use PROXY_DOWN).
    proxy: !!t.proxy,
    proxyUrl: t.proxy_url || null,
    systemProxy: t.system_proxy || null,
    proxyDown: use === "PROXY_DOWN",
    // Offered while Tor is the way out here and isn't through yet.
    offerProxy: !!t.system_proxy && !t.proxy && torIsTheWay(st) && use !== "READY" && use !== "CONNECTING",
    // The way that worked on this network last time, tried first.
    remembered: (att.find((a) => a.remembered) || {}).way || null,
    pct: t.percent != null ? t.percent : pct ? +pct[1] : null,
    bridges: att.some((a) => a.way !== "relays"),
  };
}
// The keys this computer stopped because it saw them sign on another
// computer too (rc.8: KeyView.elsewhere, with the alert
// KEY_ELSEWHERE). The stop lasts until the holder resumes the key
// (ControlCommand::ResumeKey), which clears both.
export const keysElsewhere = (S) => ((S.status && S.status.keys) || []).filter((k) => k && k.elsewhere);
export const COPIED_HOW = "One key on two computers can sign one day twice, and that stops your identity counting for 30 days or more. So this computer stopped signing when its key turned up elsewhere.";
// What it saw, by KeyElsewhereView.evidence, in one sentence: the lede.
const ELSEWHERE_SAW = {
  // Two sentences, no trailing clause (docs/ui-words.md's own example).
  VOTE: (day, O) => tr`Its key signed ${day} on another computer. ${O.This} didn't sign that day.`,
  SECOND_VOTE: (day) => tr`Its key signed ${day} twice: here, and differently on another computer.`,
  CERTIFICATE: (day, O) => tr`A certificate of ${day} holds its key's signature, which ${O.this} never made.`,
  PEER: () => tr("Another computer on the network says it runs this key too."),
  // The stop was found at start without its record (safety lane): said as
  // what it is.
  // Only what is known: the evidence itself wasn't kept, and it may have
  // been another computer's word (PEER) rather than a signature seen.
  STOPPED: (day, O) => tr`${O.This} stopped this key earlier because another computer seemed to run it too. The details weren't kept.`,
};
export function elsewhereLede(k, O) {
  const e = k && k.elsewhere;
  const f = e && ELSEWHERE_SAW[e.evidence];
  return f ? f(dayDate(e.cycle_day), O) : tr("Its key also signs on another computer.");
}
// How to stop the validator service on the other computer, whose system
// this page can't know (the words of This computer's Turn it off).
export const STOP_OTHER_HOW = "On a PC or a Mac, choose Stop the validator service in the menu of the 6529 Validator logo, by the clock or in the menu bar. On Linux, run sudo systemctl stop 6529-validator.";
// What to do: to keep this computer, stop the validator service on the
// other (pausing isn't enough: a paused validator still says it runs the
// key), then sign again here, asking first; to keep the other, leave this
// one stopped. Never Leave › Uninstall on either: it stops the keys first,
// and the key is the same key on both. The days it signed elsewhere stay
// unsigned here (node elsewhere.rs resume). A page that can only look, or
// a server, has the command too (validator resume --key).
export function elsewhereSteps(S, A, O, ks) {
  const node = !!(S.session && S.session.mode === "node" && S.session.admin);
  const ask = !!S.resumeConfirm;
  const last = Math.max(...ks.map((k) => k.elsewhere.cycle_day));
  const confirm = ask ? h("div.card.tight.bad-card.mt12", { role: "alertdialog", "aria-label": tr("Is the other computer stopped?"), id: "resume-confirm" },
    h("b.bad", tr("Is the other computer stopped?")),
    h("p.small.mt4", tr`If both sign with this key, your identity stops counting for 30 days or more. ${dayDate(last)} and the days before stay unsigned here.`),
    h("div.btns.mt12", btn(tr("Not yet"), { cls: "btn-sm btn-primary", id: "notyet", on: () => { S.resumeConfirm = false; A.rerender(); } }),
      btn(tr("It's stopped. Sign again here"), { cls: "btn-sm btn-ghost", on: async () => {
        S.resumeConfirm = false;
        for (const k of ks) await A.control({ command: "resume_key", key_id: k.key.key_id }, `${O.This} signs again from its next signing time.`);
      } }))) : null;
  if (S.resumeFocus) { S.resumeFocus = false; window.setTimeout(() => { const b = document.getElementById("notyet"); if (b) b.focus({ preventScroll: true }); }, 0); }
  return [h("p.small", tr("To keep this one, stop the validator service on the other first. "), howBox(STOP_OTHER_HOW, "keys", "fault", tr("How?"))),
    node && !ask ? h("div.btns.mt12", btn(tr("Sign again here"), { cls: "btn-ghost", on: () => { S.resumeConfirm = true; S.resumeFocus = true; A.rerender(); } })) : null,
    confirm];
}
// Under it: the other choice, why it stopped, and the command.
export function elsewhereMore(S, O, ks) {
  const node = !!(S.session && S.session.mode === "node" && S.session.admin);
  return [h("p.small.dim.mt20", tr("To keep the other one, leave this one stopped.")),
    !node || O.rack ? h("div.mt12", cmdline(tr("Or sign again here with"), `validator resume --key ${keyCode(ks[0].key.pubkey)}`)) : null,
    howBox(COPIED_HOW, "keys", "fault", tr("Why it stopped"))];
}
// What the validator saw of a way into Tor, nothing more.
const ATTEMPT_RESULT = { TIMEOUT: "Timed out", REFUSED: "Cut off", TLS: "Failed its check", OTHER: "Failing" };
// The ways into Tor and what each did, one row each, in the node's order
// (rc.7: "bridges tried one by one, each with its result"): "Tor's
// relays · Timed out", "Snowflake · Trying, 1 min", and "Next" for a way
// the node lists as still to come. What each way is, behind its How?.
// o.torHow: What Tor does beside What these are, where the page has no
// other place for it (Today while it tries bridges by itself).
export function torAttempts(w, o = {}) {
  if (!w.attempts.length) return null;
  const row = (a) => {
    const [ic, cls, words] = a.state === "connected" ? ["checkc", "done", "Connected"]
      : a.state === "trying" ? ["busy", "now", `Trying${a.secs != null ? `, ${elapsedWords(a.secs * 1000)}` : ""}`]
        : a.state === "failed" ? ["alert", "fail", ATTEMPT_RESULT[a.reason] || "Didn't connect"] : ["ring", "wait", a.remembered ? "Worked here last time" : "Next"];
    return h("li", { class: cls }, icon(ic, cls === "fail" ? "g dim" : ""), h("div", TOR_WAYS[a.way] || a.way, a.remembered && a.state !== "waiting" ? h("span.cap", " · worked here last time") : null), h("span.r", words));
  };
  // The list's two folds on one line under it (14 Nov).
  return [h("ul.checks.torways.mt12", { "aria-label": tr("Ways into Tor, tried in turn"), "data-words": "data" }, w.attempts.map(row)),
    // Help's page once in the panel, on step 2's fold (2 Dec: the
    // same link twice); these stand alone.
    h("div.howrow.mt8", howBox(WAYS_HOW, null, null, tr("What these are")),
      w.attempts.some((a) => a.way === "moat") ? howBox(MOAT_HOW, null, null, tr("Asking the Tor Project")) : null,
      o.torHow ? howBox(TOR_HOW, null, null, tr("What Tor does")) : null)];
}
// The Tor Project's own bridge service, as Tor Browser asks it:
// what it sends.
// It carries a country code only when the holder set one
// (bridges-fields.md): never a key or an address of this computer.
export const MOAT_HOW = "It asks the Tor Project's bridge service for other bridges, as Tor Browser does. The request carries no key or address of yours, and a country code only if you set one.";
export const WAYS_HOW = "A bridge is a way into Tor that isn't on Tor's public list. WebTunnel looks like a visit to a website, obfs4 like random data, and Snowflake like a video call.";
// A time so far, as the app's Starting screen says it (crates/app,
// app-fields.md): "41 s", "3 min", "1 h 5 min".
export function elapsedWords(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} s`;
  if (s < 3600) return tr`${Math.floor(s / 60)} min`;
  const m = Math.floor((s % 3600) / 60);
  return `${Math.floor(s / 3600)} h${m ? ` ${m} min` : ""}`;
}

// ---------------------------------------------------------------- what it is doing now (rc.7)
// "We really need to give people a view in rc7 of what the app is doing":
// the validator service's start, step by step, as it writes it to
// run/progress.json (node_api::progress, GET
// /api/v1/progress), so the app's Starting screen and the page tell one
// story in the same words. The now line is the app's: the step that began
// last and still runs, "{doing}: {detail}", else "{doing}: {elapsed}".
export function progressNow(S) {
  const p = S.progress;
  if (!p || !Array.isArray(p.steps)) return null;
  const now = (S.now ? S.now() : S.status.now_unix) * 1000;
  const run = p.steps.filter((x) => x.state === "running").sort((a, b) => (b.since_unix_ms || 0) - (a.since_unix_ms || 0))[0];
  if (!run) return null;
  const el = run.since_unix_ms != null ? elapsedWords(now - run.since_unix_ms) : null;
  return { step: run.step, text: `${run.doing || run.label}${run.detail ? `: ${run.detail}` : el ? `: ${el}` : ""}`, elapsed: run.detail ? el : null };
}
// B145: how long ago the history's work last moved, or how long its stage
// has run where nothing has moved yet (DataView.moved_unix,
// stage_since_unix), so a slow step still shows it is alive ("last one 2 s
// ago", "started 3 min ago"). Null from an older node.
export function stageFresh(S) {
  const d = S.status.data;
  if (d.moved_unix == null || d.stage_since_unix == null) return null;
  const now = S.now ? S.now() : S.status.now_unix;
  const moved = d.moved_unix > d.stage_since_unix;
  return { moved, ago: elapsedWords(Math.max(0, now - (moved ? d.moved_unix : d.stage_since_unix)) * 1000) };
}
// The same as a sentence: "Last page 2 s ago.", else "Started 3 min ago."
export function freshLine(S, what) {
  const f = stageFresh(S);
  return !f ? null : f.moved ? tr`Last ${what} ${f.ago} ago.` : tr`Started ${f.ago} ago.`;
}
// Each step of Ready to sign with what the service is doing for it now,
// live: Connect to the network while Tor connects or peers are found,
// Ethereum while its servers are asked: "{doing}: {detail}, {elapsed}", as
// the app's Starting screen writes it.
export function liveSteps(S) {
  const p = S.progress;
  const out = {};
  const now = (S.now ? S.now() : S.status.now_unix) * 1000;
  for (const x of (p && Array.isArray(p.steps) ? p.steps : [])) {
    if (x.state !== "running") continue;
    const el = x.since_unix_ms != null ? elapsedWords(now - x.since_unix_ms) : null;
    const t = `${x.doing || x.label}${x.detail ? `: ${x.detail}${el ? `, ${el}` : ""}` : el ? `: ${el}` : ""}`;
    const id = { tor: "peers", peers: "peers", ethereum: "eth" }[x.step];
    // Tor first, while it connects: peers come after it.
    if (id && !(x.step === "peers" && out.peers)) out[id] = t;
  }
  if (S.status) {
    const w = torWay(S);
    // No file (an older service): Tor's own fields, where it sends them.
    if (!out.peers && (w.secs != null || w.bridges)) { const t = torNow(w); if (t) out.peers = t; }
    // Through a bridge: said on the step, so it shows (B119).
    if (w.ready && w.via && w.via !== "relays" && !out.peers) out.peers = `Connected to Tor through ${bridgeName(w.via)}. Looking for other validators.`;
  }
  return out;
}
// The line itself: a moving mark, the words, and how long beside a detail.
export function nowLine(S, w) {
  const p = progressNow(S);
  const t = p ? p.text : w ? torNow(w) : null;
  if (!t) return null;
  return h("p.small.nowline", { role: "status" }, icon("busy", "g you"), h("span", t, p && p.elapsed ? `, ${p.elapsed}` : ""));
}
// The restart notice, as the app writes it (crates/app pages.rs
// restart_notice): "The validator service stopped and Windows restarted it
// (2nd time). No Ethereum server answered through Tor."
const ORD = (n) => `${n}${n % 100 >= 11 && n % 100 <= 13 ? "th" : ["th", "st", "nd", "rd"][n % 10] || "th"}`;
// B145: a stop on purpose (Stop, an update, the computer restarting) says
// so too, with its time, and each says the work goes on (testers, rc.7: "3
// of 8 steps done" came back as a fresh start with nothing to say why).
// Short: it sits on screens near their word budgets.
export const CARRIES_ON = "It keeps what it finished.";
export function restartWords(S) {
  const p = S.progress;
  if (!p || !p.previous) return null;
  const prev = p.previous;
  const at = prev.unix_ms ? ` at ${hereFrom(Math.floor(prev.unix_ms / 1000), S.now ? S.now() : S.status.now_unix)}` : "";
  if (prev.ended === "stopped") return tr`Stopped${at}${prev.text ? ` ${prev.text}` : ""}, then started again. ${CARRIES_ON}`;
  if (!(p.restarts > 0)) return null;
  const os = machine(S).os;
  const who = p.under_service && os === "win" ? "Windows restarted it" : p.under_service && os === "mac" ? "macOS restarted it" : "it was started again";
  return `The validator service stopped${at} and ${who} (${ORD(p.restarts)} time). ${prev.text ? `${prev.text} ` : ""}${CARRIES_ON}`;
}
export function restartNotice(S) {
  const t = restartWords(S);
  return t ? h("p.small.notice", t) : null;
}
// Recent events, newest first, behind a Details fold: what the service did
// and when, in its own plain words (run/progress.json events).
export function eventsFold(S) {
  const ev = S.progress && Array.isArray(S.progress.events) ? S.progress.events.slice(-12).reverse() : [];
  if (!ev.length) return null;
  return h("details.ways.mt12.evfold", { "data-key": "events" }, h("summary", tr("Details")),
    h("ul.list.tight.events.mt8", ev.map((e) => h("li", { class: e.level === "error" ? "bad" : e.level === "warn" ? "warn" : "" },
      h("span.cap.mono", shortTime(Math.floor(e.unix_ms / 1000))), h("span", e.text)))));
}
// A bridge, with its article: "a Snowflake bridge", "an obfs4 bridge",
// "your own bridges".
export const bridgeName = (way) => (way === "configured" ? "your own bridges" : `${way === "obfs4" ? "an" : "a"} ${TOR_WAYS[way] || way} bridge`);
// What Tor is doing right now, in the app's form ("{doing}: {detail}",
// else "{doing}: {elapsed}"): "Trying a Snowflake bridge: 4 min",
// "Connecting to Tor: 40%". Null when it is connected or off.
export function torNow(w) {
  // Through a proxy that doesn't answer, nothing is being tried.
  if (w.proxyDown) return null;
  if (!w.on || w.direct || w.ready) return null;
  // An older node says only BLOCKED: nothing to add to the headline.
  if (w.blocked && !w.bridges && w.secs == null) return null;
  const el = w.secs != null ? elapsedWords(w.secs * 1000) : null;
  if (w.offline) return tr("Waiting for an internet connection");
  if (w.portal) return tr("Waiting for this network's sign-in");
  if (w.lost && !w.trying) return tr`Reconnecting to Tor${el ? `: ${el}` : ""}`;
  if (w.trying && w.trying === w.remembered) return tr`Using the bridge that worked here last time${el ? `: ${el}` : ""}`;
  if (w.trying === "moat") return tr`Asking the Tor Project for other bridges${el ? `: ${el}` : ""}`;
  if (w.trying && w.trying !== "relays") return tr`Trying ${bridgeName(w.trying)}${el ? `: ${el}` : ""}`;
  if (w.blocked) return w.next != null ? tr`Trying again in ${elapsedWords(w.next * 1000)}` : tr`Connecting to Tor${el ? `: ${el}` : ""}`;
  return tr`Connecting to Tor${w.pct != null ? `: ${w.pct}%` : el ? `: ${el}` : ""}`;
}
// What the validator saw, when it has no rows of its own to say it.
// From TorView.reason, as the node classes it: timed out, refused or
// reset, an encryption check that failed, or anything else.
const TOR_REASON = {
  TIMEOUT: "Every connection to Tor timed out.",
  REFUSED: "Every connection to Tor was cut off.",
  TLS: "Tor's connections failed their check.",
  OTHER: "Tor's connections are failing.",
};
// The line under a blocked screen's headline: what it is doing about it,
// or, once every way failed this round, that none worked. Each way's own
// result is its row (torAttempts), so what it saw is said here only where
// there are no rows.
export function torBlockedLede(w, O, o = {}) {
  // Lost after it was connected here: nothing failed for good yet.
  if (w.lost) return tr`${O.This} was connected through Tor and lost it. It reconnects by itself.`;
  const cause = (w.reason && TOR_REASON[w.reason]) || null;
  // rc.7 has one way, Tor's relays, and Tor keeps retrying it after
  // BLOCKED: said so, with what it saw. Today's
  // line under it ("Connecting to Tor: 7 min") says it is trying, and its
  // lede says when it signs again (o.noTrying; rc.10: its answer within
  // 40 words).
  if (w.allFailed && !w.bridges) return `${cause || TOR_REASON.OTHER}${o.noTrying ? "" : " It keeps trying."}`;
  if (w.allFailed) return tr("None of the ways into Tor worked here.");
  if (w.bridges) return w.attempts.length ? tr`${O.This} is trying bridges by itself.` : `${cause ? `${cause} ` : ""}${O.This} is trying bridges by itself.`;
  return cause ? tr`${cause} Bridges may help.` : tr("Bridges may help.");
}
// rc.13: a proxy's address without its scheme (127.0.0.1:7890). Said in
// one place only, behind How? or on Settings' row (the
// lines are budgeted).
export const proxyAddress = (url) => String(url || "").replace(/^[a-z0-9]+:\/\//i, "").replace(/\/$/, "");
export const PROXY_HOW = "Some networks let connections out only through a proxy program. The proxy sees that this computer connects to Tor, never what it sends.";
// What to do while the proxy for Tor isn't answering (no
// guess at the cause).
export const PROXY_DOWN_DO = "Open the program that runs it, or stop using it.";
// The proxy's address in a How?, where the status gives it (a page that
// can only look reads none).
const proxyAt = (lead, url) => (url ? `${lead} ${proxyAddress(url)}. ` : "");
// The Tor line while Tor goes through a proxy, never its address: "this
// computer's" while it is the one the computer's settings name.
export const proxyLine = (t) => (t.system_proxy && t.proxy_url === t.system_proxy ? tr("Through this computer's proxy") : tr("Through a proxy you set"));
// "Use this computer's proxy for Tor" while Tor is stuck and this
// computer names one; "The proxy for Tor isn't answering" while the one
// it goes through is silent. Each with its one button, for the holder.
export function proxyItem(S, A, w) {
  const node = !!(S.session && S.session.mode === "node" && S.session.admin);
  // (A proxy that doesn't answer is the headline's, with its button.)
  if (!w.offerProxy || !node) return null;
  return h("li", h("p.toptl", h("b", tr("Use this computer's proxy for Tor.")), tr(" This computer goes online through a proxy program. Tor can go through it too. "), howBox(`${proxyAt("This computer's proxy is at", w.systemProxy)}${PROXY_HOW}`, "privacy", "blocked", tr("How?"))),
    h("div.btns.mt8", btn(tr("Use it for Tor"), { cls: "btn-sm btn-ghost", on: () => setProxy(A, w.systemProxy, "Tor goes through this computer's proxy now.") })));
}
// The holder's proxy for Tor; the success words only when it is in
// effect now (a node with its own onion service takes it at its next
// start, and says so).
export async function setProxy(A, proxy, done) {
  const r = await A.control({ command: "configure", tor_proxy: proxy }, null);
  // Not over "It goes on by itself" (a change still under way).
  const going = r && Array.isArray(r.warnings) && r.warnings.some((w) => /goes on by itself/.test(w));
  if (r && r.reply === "configured" && r.restart === false && !going) A.flash(done);
  return r;
}
export const stopProxy = (A, cls = "btn-sm btn-ghost") => btn(tr("Stop using the proxy"), { cls, on: () => setProxy(A, "", "Tor connects directly again.") });
// The proxy's How? on the screens that say it isn't answering.
// linked false: Help's page is linked elsewhere on the screen
export const proxyDownHow = (w, linked = true) => howBox(`${proxyAt("Tor goes through the proxy at", w.proxyUrl)}${PROXY_HOW}`, linked ? "privacy" : null, linked ? "blocked" : null, tr("How?"));

// What Tor does for the holder, and why a network blocks it: the
// headline's How?.
// The app's own words (crates/app pages.rs HOW_TOR, HOW_TOR_TIPS,
// HOW_ETHEREUM), so the app and the page tell one story.
export const TOR_HOW = "Tor sends the validator's connections through relays around the world, so peers and Ethereum servers can't see this computer's internet address. Some networks stop connections to Tor's relays.";
export const ETH_ASK_HOW = "The validator reads Ethereum from public servers and checks every answer itself. It asks them one after another, and over Tor one can take a minute to answer.";
// Why it waits between rounds: the How? of "Trying again in 4 min".
export const AGAIN_HOW = "Between rounds it waits a few minutes, then tries every way again, so it gets through by itself once something changes.";

// "Connect without Tor on this network", asking first (P53 §15.2 step 3):
// [its button, for the holder of a node page, until pressed; the
// confirmation, once pressed]. Tor's options' last step, and the Update
// page's after an automatic download Tor kept from working (rc.26).
export function directAsk(S, A, O) {
  const node = !!(S.session && S.session.mode === "node" && S.session.admin);
  const ask = !!S.directConfirm;
  const confirm = ask ? h("div.card.tight.bad-card.mt12", { role: "alertdialog", "aria-label": tr("Connect without Tor on this network?"), id: "direct-confirm" },
    h("b.bad", tr("Connect without Tor on this network?")),
    h("p.small.mt4", tr`Peers and Ethereum servers would see this network's IP address. Next to your identity's public signatures, that can link your identity to this place. On any other network ${O.this} uses Tor again.`),
    h("div.btns.mt12", btn(tr("Keep trying Tor"), { cls: "btn-sm btn-primary", id: "keeptry", on: () => { S.directConfirm = false; A.rerender(); } }),
      btn("Connect without Tor", { cls: "btn-sm btn-ghost", on: async () => { S.directConfirm = false; await A.control({ command: "connect_without_tor" }, `Connecting without Tor on this network. Elsewhere ${O.this} uses Tor again.`); } }))) : null;
  if (S.directFocus) { S.directFocus = false; window.setTimeout(() => { const b = document.getElementById("keeptry"); if (b) b.focus({ preventScroll: true }); }, 0); }
  return [node && !ask ? h("div.btns.mt8", btn(tr("Connect without Tor on this network"), { cls: "btn-sm btn-ghost", on: () => { S.directConfirm = true; S.directFocus = true; A.rerender(); } })) : null, confirm];
}
// The three things a holder can do when Tor is blocked, in this order
// (rc.7: "it can have for sure a connect without tor button but
// should have all the other options too"): wait while it tries the ways
// in (or for its next round); check this computer and network, with
// general advice in Tor's own manner behind its How?; last, connect without
// Tor on this network, its cost in one line, asking first (P53 §15.2 step
// 3: switching Tor off at home asks first and says what it gives away;
// agreed, rc.7). A node that can't connect without Tor on one
// network (an older one) keeps Settings' Tor switch as its last resort.
// o.first: false where the page's action slot already holds the first
// (an older node's "Add bridges").
export function torOptions(S, A, O, w, o = {}) {
  const node = !!(S.session && S.session.mode === "node" && S.session.admin);
  const [askBtn, confirm] = directAsk(S, A, O);
  // One line per option, its detail and its cost behind its How? (rc.8:
  // the screens went over 120 words once a node offered Connect without
  // Tor); the confirmation says the cost in full.
  const last = w.canDirect
    ? [howBox(tr`Peers and Ethereum servers then see this network's IP address, which shows roughly where ${O.this} is. Your key never leaves ${O.this}. On any other network it uses Tor again.`, null, null, tr("How?")), null,
      askBtn, confirm]
    : [howBox(tr`Servers and validators then see ${O.this}'s internet address.`, null, null, tr("How?"))];
  // Through a proxy that doesn't answer, every bridge goes through it too:
  // nothing to wait for.
  const first = o.first === false || w.proxyDown ? null
    : w.bridges ? h("li", h("b", w.allFailed ? tr("Wait for its next try.") : tr("Wait while it tries bridges.")), torAttempts(w, { torHow: o.torHow }) || tr(" It tries bridges by itself, and keeps trying."),
      // the wait in one short line, why behind its fold (2 Dec)
      w.allFailed && w.next != null ? h("p.small.mt8", tr`Trying again in ${elapsedWords(w.next * 1000)}.`, howBox(AGAIN_HOW, null, null, tr("Why?"))) : null)
      : h("li", h("b", tr("Add bridges.")), h("div.btns.mt8", btn(tr("Add bridges"), { href: "/settings#bridges", cls: "btn-sm btn-ghost" })), bridgesHow());
  // rc.13: this computer's proxy first, where it names one and Tor goes
  // through none.
  const proxy = proxyItem(S, A, w);
  return h("div.card.toropts", { id: "tor-options" }, h("span.label", tr("What you can do")),
    h("ol.plainsteps.numbered.mt12", proxy, first,
      h("li", h("p.toptl", h("b", tr("Check this computer and network.")), " ", howBox(CHECK_HOW, "privacy", "blocked", tr("How?")))),
      // The button names it, so the step doesn't (14 Nov).
      h("li", h("p.toptl", h("b", w.canDirect ? (node ? tr("Last resort.") : tr("Last, connect without Tor.")) : tr("Last, turn Tor off in Settings › Privacy.")), " ", last[0]), last.slice(2))),
    appTalks(S) ? h("p.reportline", reportProblem(S)) : h("div.reportline", torReportFold(S, A)));
}
// General advice, of the kind Tor's own troubleshooting gives, one line
// each (rc.7: "good general advice of the type the tor project
// gives but no need to be overly wordy").
// 2 Dec: three short lines, not a paragraph.
export const CHECK_HOW = ["Tor needs the right clock and time zone.", "A firewall, antivirus or VPN can block Tor.", "Another network may work."];

export function machine(S) {
  const su = S.setup, st = S.status;
  const os = su ? su.os : null;
  const key = st && st.keys && st.keys[0];
  // The machine's own name (config [node] name) before its newest key's
  // label (after keygen --label "closet pi new" every
  // screen took the key's label as the machine's name).
  const dev = (st && st.name) || (key && key.key.label) || (su && su.device) || null;
  const rack = (st ? st.mode : su && su.detected_mode) === "rack";
  const piRe = /raspberry|(^|\s)pi(\s|$)/i;
  const pi = piRe.test(String(dev || "")) || piRe.test(String((su && su.device) || "")) || piRe.test(String((key && key.key.label) || ""));
  let O;
  if (os === "macos") {
    O = { os: "mac", this: "this computer", This: "This computer", tray: "the menu bar", backup: "Time Machine", icon: "computer", dl: "Download for Mac", device: "Mac" };
  } else if (os === "windows") {
    O = { os: "win", this: "this computer", This: "This computer", tray: "the notification area", backup: "File History and system images", icon: "computer", dl: "Download for Windows", device: "PC" };
  } else if (os === "linux") {
    const headless = !!(su && su.headless);
    // One word on every system (14 Nov): "this computer".
    O = { os: pi ? "pi" : "linux", this: "this computer", This: "This computer",
      tray: headless ? null : "the panel",
      backup: pi ? "disk and SD-card images" : "disk images", icon: pi ? "board" : headless ? "rack" : "computer", dl: "Download for Linux", device: pi ? "Raspberry Pi" : "This computer" };
  } else {
    O = { os: null, this: "this computer", This: "This computer", tray: null, backup: "backups", icon: "computer", dl: "Download", device: "This computer" };
  }
  // A data center's page is read from another machine (an SSH tunnel or a
  // sign-in link), so there it is "this server" (14 Nov).
  if (rack && !pi) { O.this = "this server"; O.This = "This server"; O.icon = "rack"; O.tray = null; O.backup = "server backups and disk images"; if (O.device === "This computer") O.device = "This server"; }
  // 0.1.0 ships no tray (A13): nothing here promises a notification.
  O.notify = null;
  // rc.5 keeps the key's password in a file beside the key
  // (secrets/password), which an administrator, or the account the
  // validator runs as, can read too (B25: "only the validator"
  // overclaimed). It has no other way (B76: SetupView.key_password is gone,
  // and with it the keychains this line once chose between).
  O.keychain = "a file next to the key";
  for (const key of ["this", "This", "tray", "backup", "dl", "keychain"]) {
    if (O[key]) O[key] = tr(O[key]);
  }
  O.device = dev || (su && su.device) || tr(O.device);
  O.rack = rack;
  return O;
}

// ---------------------------------------------------------------- the key, in one set of words (B26)
// Where the validator's folder may and may not come back from is the key
// step's own three lines (setup.js keepFolder); a new computer's steps are
// in Keys › How keys work › A new computer (pages.js keysHow).
// The way to the full answers (pages.js keysHow), from each step: a link
// under the last card, never a card of its own (a card
// holding only a title and a link looked broken).
export const howKeys = (cls, section) => h(`p.cap.howkeys${cls || ".mt8"}`, h("a", { href: helpHref("keys", section), "data-nav": "" }, tr("How keys work "), icon("arrow", "g")));
// Where an authorization went (B39): the peers it was sent to pass it on
// over the grants topic; with none yet, the node sends it once one
// connects (api.rs submit).
// "strangers' computers now have my wallet's
// signature", so what makes it ordinary.
export const sentWords = (peers, O) => peers === 1 ? tr`To the validator ${O.this} is connected to, which passes it on. It's public, like everything your wallet does on Ethereum.`
  : peers ? tr`To the ${plural(peers, "validator")} ${O.this} is connected to, which pass it on. It's public, like everything your wallet does on Ethereum.`
    : tr`Not yet. Your authorization goes out by itself once ${O.this} connects.`;

// A key's last seven days (B47: "what are these circles"): before
// its first counting day one line; after, the seven markers and how many it
// signed, "7 of 7 days signed" (B70: one line; the Keys card says
// once what the markers are).
export function daysLine(days, from, upto) {
  if (from == null || from > upto) return h("p.cap.daysline", from != null ? tr`No signing days yet. The first is ${dayDate(from)}.` : tr("No signing days yet. The first is the day after your wallet authorizes it."));
  // rc.26: a day whose signers this computer doesn't know (it was
  // off) is never counted, signed or not: "4 of 4 known days signed, 3 not
  // known here", never "4 of the last 7".
  const unknown = days.filter((d) => d.st === "unknown" && !d.today).length;
  const counted = days.filter((d) => d.st !== "pre" && d.st !== "unknown" && !(d.today && d.st !== "signed" && d.st !== "miss"));
  const signed = counted.filter((d) => d.st === "signed").length;
  const notKnown = `${unknown} not known here`;
  // "of the last 7" (a reader worked out what 7 of 7
  // counted).
  const words = unknown ? (counted.length ? tr`${signed} of ${counted.length} known ${counted.length === 1 ? "day" : "days"} signed, ${notKnown}` : tr("No day known here yet"))
    : !counted.length ? tr("Today is its first day") : counted.length === 1 ? (signed ? tr("Signed its first day") : tr("Didn't sign its first day")) : tr`${signed} of the last ${counted.length} days signed`;
  // A key's days, a row of data read down the Keys card as Network's
  // validators' are (docs/ui-words.md, rc.10: counted apart).
  return h("div.daysline", { "data-words": "data" }, quilt(days), h("span.cap", words));
}
// A row of days is on the page: the Keys card's one caption for them.
// Lean (docs/ui-words.md): the legend in one sentence; today's ring is
// plain to see.
// rc.10: today's outline is "not yet", said so.
export const DAYS_CAPTION = "The last 7 days, oldest first. Today's is outlined, empty until it signs.";

// ---------------------------------------------------------------- reading the status
const FINAL_STATES = ["CERTIFIED", "FROZEN"];
export const isFinal = (c) => !!c && (c.flags || []).includes("FINAL");
export function recordOf(S, day) {
  const st = S.status;
  return (st.cycles || []).find((c) => c.day === day) || (S.cycles || []).find((c) => c.day === day) || null;
}
// This machine's keys, its current one first: the newest key an
// authorization lists, else the newest that signs today, else the newest.
// The node lists them in the order they were made, so after a replacement
// the old key came first and the page described the wrong one. app.js orders the status's keys once per answer.
const LISTED = ["AUTHORIZED", "AUTHORIZED_LATER", "NOT_COUNTED"];
export function orderKeys(keys) {
  // rc.26: a key no authorization of the account lists now goes last
  // (KeyView.unlisted): it is never this computer's key while another is.
  const rank = (k) => (k.unlisted ? 3 : 0) + (LISTED.includes(k.standing) ? 0 : k.granted_for ? 1 : 2);
  return [...(keys || [])].map((k, i) => [k, i]).sort((a, b) => rank(a[0]) - rank(b[0]) || (b[0].key.created_unix || 0) - (a[0].key.created_unix || 0) || b[1] - a[1]).map(([k]) => k);
}
// 0.31.7, the family pack: this computer's key for the account `address`,
// the one rule the CLI and the day read too (node-api display
// current_key): the first in orderKeys' order among the keys the node says
// serve that account (KeyView.account), else among those that serve none
// yet. A status that names no key's account (one account here, an older
// node) has one account: its first key.
export function keyOf(S, address) {
  const ks = orderKeys((S && S.status && S.status.keys) || []);
  if (!address || !ks.some((k) => k.account)) return ks[0] || null;
  return ks.find((k) => k.account && sameId(k.account, address)) || ks.find((k) => !k.account) || null;
}

// This machine's outcome for a day: the best of its keys' (
// after a key replacement the new key's "not yet" hid that the old one
// signed that day and is in the certificate). In the certificate first,
// then signed, then waiting, then any other.
const OUTCOME_RANK = (o) => (o.in_certificate ? 0 : o.outcome === "SIGNED" ? 1 : o.outcome === "PENDING" ? 2 : NOT_ITS_DAY.includes(o.reason) ? 4 : 3);
export function ownKey(rec) {
  const ks = (rec && rec.keys) || [];
  if (ks.length < 2) return ks[0] || null;
  return ks.map((o, i) => [OUTCOME_RANK(o), i, o]).sort((a, b) => a[0] - b[0] || a[1] - b[1])[0][2];
}
// The certificate most of the weight signed, and this node's own.
export function mainCert(rec) {
  if (!rec) return null;
  const all = [rec.certificate, ...(rec.other_roots || [])].filter(Boolean);
  return all.sort((a, b) => b.signed_weight - a.signed_weight)[0] || null;
}
export const certWeight = (c) => (c && c.w ? c.signed_weight / c.w : 0);
// Whether a certificate's root is this computer's own result: the node's
// flag, or the root it computed (a tester's Mac, alone overnight, signed
// at 10:46 and its own lone vote read as "Other result").
export const ownRoot = (rec, c) => !!c && (c.ours === true || (!!rec && !!rec.cycle_root && String(rec.cycle_root).toLowerCase() === String(c.cycle_root).toLowerCase()));
// What this computer's key did, against certificate c, where c doesn't
// hold its signature: SIGNED_HERE, it signed c's own result and its
// signature isn't in c (yet, while the day is open: a certificate from the
// network made before the vote reached it); SIGNED_OTHER, it signed
// another result; SIGNED, it signed and this node can't tell which result
// (no root of its own here); PENDING, it hasn't signed yet, while the day
// is open; NONE, it didn't sign. A key signs this node's
// own result (CycleRecord.cycle_root, the root driver.rs's sign_cycle
// signs; CertificateView.ours says whether c is over it), so a different
// result only where that root differs from c's. null where the key is in
// c, or there is no key or certificate.
export function keyAgainst(rec, c) {
  const own = ownKey(rec);
  if (!own || !c || own.in_certificate) return null;
  // Pending only while the day is open: on a final day it didn't sign.
  if (own.outcome === "PENDING") return isFinal(c) ? "NONE" : "PENDING";
  if (own.outcome !== "SIGNED") return "NONE";
  if (ownRoot(rec, c)) return "SIGNED_HERE";
  return rec && rec.cycle_root ? "SIGNED_OTHER" : "SIGNED";
}
// keyAgainst in words: the certificate's line (head, line), the ring's
// words under yours (ring) and the receipt's row (row).
export function ownSignedWords(kp, final) {
  if (kp === "SIGNED_HERE") return final
    ? { head: tr("Your key signed this result."), line: tr("Its signature isn't in this certificate."), ring: "signed, not in this certificate", row: "signed this result, not in it" }
    : { head: tr("Your key signed this result."), line: tr("Its signature isn't in this certificate yet."), ring: "signed, not in this certificate yet", row: "signed this result, not in it yet" };
  if (kp === "SIGNED_OTHER") return { head: tr("Your key isn't in it."), line: tr("It signed a different result."), ring: "signed another result", row: "signed another result" };
  if (kp === "SIGNED") return { head: tr("Your key isn't in it."), line: tr("It signed, but its signature isn't in this certificate."), ring: "signed, not in this certificate", row: "signed, not in it" };
  // Not signed yet, while the day is open: the ring's own words.
  if (kp === "PENDING") return { head: tr("Your key isn't in it yet."), line: tr("It hasn't signed this day yet."), ring: null, row: "not in it yet" };
  // On a final day the ring says it too.
  if (final) return { head: tr("Your key isn't in it."), line: tr("It didn't sign this day."), ring: "didn't sign", row: null };
  return { head: tr("Your key isn't in it."), line: tr("It didn't sign this day."), ring: null, row: null };
}
// This computer signed, and the only signature it holds for the day is
// its own, on its own result: no one else's has reached it yet. Not
// "Other result", not "Your key isn't in it": waiting to hear the others.
export function loneOwn(rec) {
  const c = rec && rec.certificate;
  const own = ownKey(rec);
  if (!c || !own || own.outcome !== "SIGNED") return false;
  if ((rec.other_roots || []).length || (c.flags || []).includes("SPLIT")) return false;
  return ownRoot(rec, c) && (c.signed_keys || 0) <= 1 && (c.signing_accounts || 0) <= 1;
}
// The ring's n and k (A6, with the fallback).
export function ringCounts(S, c, rec) {
  let n = c && c.key_count, k = c && c.signed_keys;
  if (!n) n = (c && c.roster_count) || (S.network && S.network.keys) || 1;
  if (!k && c) {
    const det = S.details && S.details[c.cycle_day];
    const v = det && det.votes_by_root.find((x) => x[0] === c.cycle_root);
    k = v ? v[1] : Math.min(n, c.signing_accounts);
  }
  return { n: Math.max(1, n), k: k || 0, own: !!(rec && ownKey(rec) && ownKey(rec).in_certificate) };
}
// B51's level names, for the certificate, which shows them as
// a scale.
export const levelName = (c) => (c ? { STRONG: "Strong", MAJORITY: "Majority", WEAK: "Weak" }[c.level] || "" : "");
export const LEVEL_SCALE = "The levels are Weak, Majority (more than 1/2) and Strong (more than 2/3). Only Strong means agreed.";
// The certificate's verdict names the level; what it means is its How?
// (B51: the levels explained: three grades to
// learn on the open page).
export const levelHow = (dayOne) => (dayOne ? `Strong means more than 2/3 of ${baseWords(dayOne)} signed one result. More than 1/2 is Majority, less is Weak. Only Strong counts as agreed.`
  : `Strong means identities holding more than 2/3 of the TDH signed one result, Majority more than 1/2. ${TDH_THAT_COUNTS}`);
// A day's state in a word: agreed or not. Lists of days and the record's
// row say this; the certificate names the level beside it (every row said Strong with no word on what else it could say, and
// "Majority so far" read as a win).
export const levelWord = (c, sofar) => {
  if (!c) return "";
  if (sofar) return certWeight(c) > 2 / 3 ? tr("Agreed") : tr("Not agreed yet");
  return c.level === "STRONG" ? tr("Agreed") : tr("Not agreed");
};
// What a day's share so far means, in sentences; on day one, of the TDH that took part.
export function soFarWords(c, dayOne) {
  const w = certWeight(c);
  // never "counted TDH" on the certificate (1 Dec)
  const base = dayOne ? baseWords(true) : "the TDH";
  if (w > 2 / 3) return tr`More than ${"2/3"} of ${base} has signed, so the day is agreed.`;
  return tr`${w > 0.5 ? "More than 1/2" : "Less than half"} of ${base} has signed so far, and a day is agreed once more than ${"2/3"} has.`;
}
// The time to update by: the node's (StatusSnapshot.update_by_unix, the
// horizon in force: the 6529 chain's rule set's, else its release's
// date), else the page's compiled one for a node
// that doesn't say (an older build, the grant page). Null on a test
// network, which reads no Ethereum (the CLI and the page
// give one date).
export function updateBy(S) {
  const st = S.status;
  if (st && st.update_by_unix != null) return st.update_by_unix;
  return isTest(S) ? null : FORK_HORIZON;
}
// The day of it: Fri 15 Jan 2027 from 0.1.0-rc.25.
export const updateDay = (S) => Math.floor((updateBy(S) ?? FORK_HORIZON) / DAY);
// Past this release's date: the release list's deadline or its horizon,
// whichever is first (the node's `passed`, node-api updates.rs desired).
// It decides the steps (Update now is sooner), never a signing claim: no
// code stops signing at the list's deadline.
export function pastDue(S) {
  const u = updateView(S);
  const at = [u && u.deadline_unix, updateBy(S)].filter((x) => x != null);
  return at.length > 0 && S.now() >= Math.min(...at);
}
// This release makes no daily signatures: its horizon has passed (the
// node's `stopped`). It still follows the chain and votes until the block
// that applies the horizon's day, so never "signs nothing" (rc.25).
// The update comes first (0.31.1): past this release's deadline or its
// horizon (pastDue), or while the 6529 chain stopped on this computer as
// this release is too old to follow it (the node's `release_too_old`). An
// automatic install waits for no vote then (node-api UpdateView::vote_first).
export function updateComesFirst(S) {
  const u = updateView(S);
  return pastDue(S) || !!(u && u.release_too_old);
}
export function signsNoMore(S) {
  const h = S && S.status ? updateBy(S) : null;
  return h != null && S.now() >= h;
}
// This release can't work out day `n`: the day's cutoff (n × DAY) is at or
// past its horizon, and has come. Such a day waits for Ethereum here for
// ever, so every line about it says one thing: update (the
// rule, rc.25). Never on a test network.
export function pastHorizon(S, n) {
  const h = S && S.status ? updateBy(S) : null;
  return h != null && n != null && n * DAY >= h && S.now() >= n * DAY;
}
export const PAST_HORIZON = "This release no longer reads Ethereum, so it can't work that day out.";
// The step past the horizon: the newer release, or the next once it's out.
export function horizonStep(S) {
  const u = updateView(S);
  return u && u.newer && u.latest && !u.latest_unsafe ? `Update to ${u.latest}.` : "Install the next release once it's out.";
}
// Past the horizon it makes no daily signatures: the sentence every "Daily
// TDH signing goes on" becomes then (rc.25), with no leading space.
export const NO_DAILY = "This release no longer reads Ethereum, so it makes no daily signatures.";
export const dailyGoesOn = (S) => (signsNoMore(S) ? NO_DAILY : "Daily TDH signing goes on.");
// The fork horizon's one line: the node's UPDATE_DEADLINE alert in its own
// words, "Update to 0.1.1: this validator stops reading Ethereum on Fri
// 15 Jan 2027, …" (node-api updates.rs horizon_line; rc.25). The node
// raises it from 48 hours before the horizon, and after it, with a newer
// release listed. It is the one place a page says the horizon's date.
// Told from the list's deadline by its code and the horizon's own date
// after "reading Ethereum on", which the list's words never say (they make
// no claim about Ethereum). Null when the node hasn't raised it.
export const isHorizonAlert = (a, S) => {
  const h = S && S.status ? updateBy(S) : null;
  return !!a && a.code === "UPDATE_DEADLINE" && h != null && String(a.message || "").includes(`reading Ethereum on ${dayDate(Math.floor(h / DAY), true)}`);
};
export function horizonAlert(S) {
  const all = [...((S && S.alerts) || []), ...((S && S.status && S.status.alerts) || [])];
  return all.find((a) => isHorizonAlert(a, S)) || null;
}
// It needs the holder until seen (the node's needs_you).
export const horizonNeeds = (S) => alertNeeds(horizonAlert(S));
// The day this build must be replaced by: the release list's deadline (a
// version below its min_supported), as the node's UPDATE_DEADLINE alert
// takes it (node-api updates.rs desired). Never the horizon the build was
// made with (rc.25: the date-first note read as confusing).
// {at, reason}, or null.
export function updateDue(S) {
  const u = updateView(S);
  return u && u.deadline_unix != null ? { at: u.deadline_unix, reason: u.deadline_reason || null } : null;
}
export const dueDay = (S) => { const d = updateDue(S); return d ? Math.floor(d.at / DAY) : null; };
// The update strip, from 11 days before the list's deadline.
// Red, and counted as needing the holder, only once a newer release is
// listed: before that there is nothing to install ("1
// needs you" while the row said to wait for the release).
export function deadline(S) {
  const due = updateDue(S);
  if (!due) return { show: false, rose: false, days: null };
  const days = Math.ceil((due.at - S.now()) / DAY);
  const u = updateView(S);
  // A release 6529's list marks unsafe itself is nothing to install.
  const newer = !!(u && u.newer && u.latest && !u.latest_unsafe);
  // From its day on, the date has passed: never "before" or "until" it
  // (LB10), red, as the list no longer supports the release (no code stops
  // its signing there; only the horizon stops its daily signatures). It
  // needs the holder only with something to install by hand (`need`): one
  // that installs by itself doesn't.
  // Past the date, one that installs by itself needs the holder too:
  // Update now is sooner.
  const days0 = Math.ceil((due.at - S.now()) / DAY) <= 0;
  const installingNow = !!(u && u.auto && u.auto.state === "INSTALLING" && !u.auto.waiting_for);
  const mine = newer && (!autoHandles(S) || (days0 && !installingNow)) && !autoWentBack(S) && !autoBusyElse(S);
  return { show: days <= 11, rose: (days <= 3 && mine) || days <= 0, need: days <= 11 && mine, days, passed: days <= 0 };
}

// ---------------------------------------------------------------- the release check
// The node's view of the newest signed release list it holds
// (StatusSnapshot.update). Null from a build without the check (0.1.0-rc.4
// and older) and on the grant page: then every screen says what it said
// before, the horizon only.
export const updateView = (S) => (S && S.status && S.status.update) || null;
// This build's version as the list names it (0.1.0-rc.5), else the one it
// reports.
export const runningVersion = (S) => { const u = updateView(S); return (u && u.current) || (S.status && S.status.release) || ""; };
// The app's window says the validator runs without it (rc.10:
// testers with 6529 Desktop too couldn't find the Validator once its
// window was closed). The logo's place in each system's words, as Settings
// says it (pages.js, "To turn it off").
const TRAY_AT = { mac: "in the menu bar", win: "by the clock", linux: "in the panel", pi: "in the panel" };
export function backgroundWords(O) {
  const at = TRAY_AT[O && O.os];
  return tr`The validator runs in the background. Closing this window doesn't stop it.${at ? ` The 6529 Validator logo ${at} opens it again.` : ""}`;
}
// The release under the logo (rc.10): the one running here; in the
// app's window, the app's own (its login header, session.app_release) and
// the service's beside it when they differ, as after an update the
// service hasn't started into. The service serves this page, so its
// release is the page's.
export function releaseShown(S) {
  const svc = runningVersion(S);
  const app = S && S.session && S.session.app && S.session.app_release ? S.session.app_release : null;
  if (app && svc && app !== svc) return { lines: [`App ${app}`, `Service ${svc}`], one: `App ${app} · Service ${svc}`, title: tr`The app is ${app}. The validator service runs ${svc}.`, differs: true };
  const v = svc || app;
  return v ? { lines: [v], one: `Version ${v}`, title: tr`Version ${v}`, differs: false } : null;
}
// A newer release marked urgent, or this release listed unsafe: the red
// strip on every page.
export function urgentUpdate(S) {
  const u = updateView(S);
  // An urgent release 6529's list also marks unsafe is nothing to install.
  return !!u && ((u.state === "URGENT" && !u.latest_unsafe) || !!u.unsafe_reason) && !urgentQuiet(S);
}
// An urgent release with no step for the holder, while this release still
// signs: the updater went back from it, or goes back or checks the release
// before. A note, as the node's alert for it (node-api
// UpdateView::urgent_without_step): no red strip, nothing that needs you.
export function urgentQuiet(S) {
  const u = updateView(S);
  if (!u || u.state !== "URGENT" || u.unsafe_reason || !u.newer) return false;
  // Past this release's date it needs the holder, but while the fix
  // installs now there is nothing to do.
  const installingNow = u.auto && u.auto.state === "INSTALLING" && !u.auto.waiting_for;
  if (pastDue(S) && !installingNow) return false;
  // It installs by itself and no restart waits for the holder.
  return autoWentBack(S) || (autoBusyElse(S) && !backRestart(u.auto.waiting_for)) || (autoHandles(S) && !autoRestart(S));
}
// A newer release, quietly: a blue dot on Settings (the tab, the menu,
// the phone's tab bar) and, where the bar has room, a notice to Update.
export function updateAvailable(S) {
  const u = updateView(S);
  return !!u && (u.state === "AVAILABLE" || urgentQuiet(S)) && !!u.latest;
}
// Updates install by themselves here: this install can (UpdateView.auto
// set), the switch is on, so is the check that brings them, and nothing
// stops the updater (BLOCKED, such as a Mac user who can't replace the app;
// the app that couldn't set the updater up, appUpdaterFailed).
export function autoInstalls(S) {
  const u = updateView(S);
  return !!(u && u.auto && u.auto.on && u.check && u.auto.state !== "BLOCKED") && !appUpdaterFailed(S);
}
// rc.26: the 6529 Validator app on this Mac couldn't set up the automatic
// updater (crates/app update.rs Told.updater, said after each of its
// looks): its words, while it tries again; null otherwise. Not while an
// install is under way, nor while the updater has run within the hour
// (AutoView.updater_ran_unix, by this computer's clock, the updater's
// own): one loaded from before still does its work.
export function appUpdaterFailed(S) {
  const w = S && S.appUpd && S.appUpd.updater;
  const u = updateView(S);
  if (typeof w !== "string" || !w || (u && u.auto && u.auto.state === "INSTALLING")) return null;
  const ran = u && u.auto && u.auto.updater_ran_unix;
  if (ran != null && Date.now() / 1000 - ran < UPDATER_FRESH) return null;
  return w;
}
// How long an updater's run counts as current: it runs every 15 minutes
// (validator autodl.rs UPDATER_FRESH).
export const UPDATER_FRESH = 60 * 60;
// The newer release itself installs by itself: its download is due, under
// way or checked, or it is installing. Not a release the updater refuses
// (it went back from it, or it didn't install): the node shows it IDLE,
// waiting for a newer list. Nor while the updater goes back or checks the
// release before (its own sentence, AutoView.waiting_for).
export function autoNextStep(S) {
  const u = updateView(S);
  return autoInstalls(S) && !!u.newer && ["WAITING", "DOWNLOADING", "READY", "INSTALLING"].includes(u.auto.state) && !autoStalled(S)
    && !autoBusyElse(S);
}
// The updater is busy with something other than installing the newer
// release: going back, checking the release before, or waiting for
// Windows to finish going back. Its sentence (AutoView.waiting_for) says
// which.
export function autoBusyElse(S) {
  const u = updateView(S);
  const w = u && u.auto && u.auto.waiting_for;
  return autoInstalls(S) && u.auto.state === "INSTALLING" && !!w && !restartFor(w);
}
// Windows finishes at its next start: the newer release's install, or the
// way back from a release that didn't run properly
// (service_sm::auto::back_restart_wait), while that release still runs.
export function autoRestart(S) {
  const u = updateView(S);
  const to = restartFor(u && u.auto && u.auto.waiting_for);
  // Windows finishes an install at its restart whatever the switch says
  // (node-api UpdateView::restart_step): the step stays when it's off.
  if (to && to !== u.current && ["INSTALLING", "OFF"].includes(u.auto.state) && u.auto.state !== "BLOCKED") return true;
  return autoInstalls(S) && u.auto.state === "INSTALLING" && backRestart(u.auto.waiting_for);
}
// Today's step for a restart only the holder can do, its release named:
// Windows' to finish an install or a way back. Null: none waits.
export function restartStep(S) {
  const u = updateView(S);
  if (!autoRestart(S)) return null;
  const w = u.auto.waiting_for;
  // What runs until then: the release before, which Windows' restart
  // replaces (node-api UpdateView::restart_step).
  return backRestart(w) ? `${runningVersion(S)} didn't run properly. ${w}` : `Restart Windows to finish installing ${restartFor(w)}. Until then this computer runs ${runningVersion(S)}.`;
}
// While the updater goes back, or checks the release before: its sentence
// and how long the check takes, in place of a step on every screen
// (validator status.rs CHECK_TAKES).
export const CHECK_TAKES = "The check takes up to 10 minutes.";
export const busyWords = (S) => {
  const w = updateView(S).auto.waiting_for;
  return restartedLine(w) ? w : `${w} ${CHECK_TAKES}`;
};
// The updater's line after Windows restarted with the release before still
// running (validator autodl::restarted_line): it gives its own time.
export const restartedLine = (w) => typeof w === "string" && w.startsWith("Windows has restarted, and ");
// Automatic updates are on, but the updater can't install here now
// (BLOCKED: an install the system didn't finish, a data folder it can't
// trust, a Mac account that can't replace the app). Its line says why.
export function autoBlocked(S) {
  const u = updateView(S);
  return !!(u && u.auto && u.auto.on && u.check && (u.auto.state === "BLOCKED" || appUpdaterFailed(S)));
}
// Turned off (the switch, or the check of 6529.io) while Windows finishes
// something at its restart, which it
// does all the same: the install of the newer release ("installed"), or
// the way back to the release before ("back", with that release). Null:
// nothing of the kind.
export function offRestart(S) {
  const u = updateView(S);
  const a = u && u.auto;
  if (!a || (a.on && u.check) || !a.waiting_for) return null;
  const to = restartFor(a.waiting_for);
  if (to && to !== u.current) return { installed: to };
  if (backRestart(a.waiting_for)) return { back: a.waiting_for.slice(BACK_RESTART.length).replace(/\.$/, "") };
  return null;
}
// The updater's line while Windows finishes going back at its restart:
// "Restart Windows to finish going back to 0.1.0."
export const BACK_RESTART = "Restart Windows to finish going back to ";
export const backRestart = (w) => typeof w === "string" && w.startsWith(BACK_RESTART);
// The updater went back from the newer release here, so it doesn't install
// it by itself, and the next release does: no step for the holder, urgent
// or with a deadline. Not while this release is listed unsafe, nor once
// its deadline has passed and it no longer signs; then the step is the
// usual one, and Update now installs it by hand.
export function autoWentBack(S) {
  const u = updateView(S);
  if (!autoInstalls(S) || autoRefused(S) !== "ROLLED_BACK" || u.unsafe_reason) return false;
  // Another file of it, which the updater tries, isn't refused.
  if (u.auto.state !== "IDLE" && !autoBusyElse(S)) return false;
  return !pastDue(S);
}
// What every screen says of it, in place of a step; its first sentence in
// bold for a strip.
export const wentBackWords = (S, bold = false) => {
  const first = `This validator went back from ${updateView(S).latest}, so it doesn't install it by itself.`;
  return tr`${bold ? `**${first}**` : first} The next release installs by itself once it's out.`;
};
// Downloaded and checked, but the updater hasn't run here for an hour: it
// doesn't install by itself until the computer restarts.
export function autoStalled(S) {
  const u = updateView(S);
  return autoInstalls(S) && !!u.newer && u.auto.state === "READY" && u.auto.waiting_for === NO_UPDATER;
}
// What a release in that state says, on the strip and in History.
export const STALLED_STEP = "It hasn't installed by itself. Restart this computer, or install it from the Update page.";
// rc.26: a Mac whose updater doesn't run says so as BLOCKED, in any state,
// in lines that send the holder to the app (node-api install.rs
// MAC_NOT_SET_UP, MAC_NO_UPDATER), never to a restart.
export const MAC_NOT_SET_UP = "Open the 6529 Validator app once to set up automatic updates.";
export const MAC_NO_UPDATER = "The automatic updater hasn't run here for an hour. Open the 6529 Validator app to start it again.";
// With a newer release held, that is the holder's step, as Windows' and
// Linux's restart is (node-api UpdateView::restart_step): one of the
// node's two lines, or the open app's own word that it couldn't set the
// updater up while the release waits to install (appUpdaterFailed).
export function macStalled(S) {
  const u = updateView(S);
  if (!(u && u.newer && u.check && u.auto && u.auto.on)) return false;
  const node = u.auto.state === "BLOCKED" && [MAC_NOT_SET_UP, MAC_NO_UPDATER].includes(u.auto.blocked);
  return node || (!!appUpdaterFailed(S) && ["WAITING", "DOWNLOADING", "READY"].includes(u.auto.state));
}
// The step for a release the updater doesn't install because it doesn't
// run here: the Mac's (open the app; with the app open and saying why, by
// hand), else Windows' and Linux's restart.
export function stalledStep(S) {
  if (!macStalled(S)) return STALLED_STEP;
  return appUpdaterFailed(S) ? "It hasn't installed by itself. Install it from the Update page." : "It hasn't installed by itself. Open the 6529 Validator app, or install it from the Update page.";
}
// It installs by itself and the holder has no step to take: not while a
// release that can sign wrong still signs (Pause comes first).
export function autoHandles(S) {
  const paused = !!(S && S.status && S.status.signing_paused);
  return autoNextStep(S) && updateView(S).install !== "appimage" && !(signsWrong(S) && !paused);
}
// The file changed, but the running validator still needs a restart.
export function imageRestart(u) {
  return u && u.install === "appimage" && u.auto && u.auto.state === "READY" && !u.install_file && !u.download
    ? u.auto.waiting_for : null;
}
// A replaced file may lose its approval before the next launch. Keep the
// warning visible even with checks off, including on Update itself.
export function imageWarning(S, onUpdate = false) {
  const u = updateView(S);
  if (u?.install !== "appimage" || !u.warning) return null;
  // The previous page is still on screen. Announce only a new warning,
  // even when moving to Update removes the button beside it.
  const message = h("span#appimage-warning-text", u.warning);
  const same = document.getElementById(message.id)?.textContent === message.textContent;
  return h("div.banner.need", { role: same ? null : "alert", id: "appimage-warning" }, h("div.wrap", icon("alert", "g"),
    message, onUpdate || urgentUpdate(S) ? null
      : h("div.act", btn(tr("Update"), { href: "/update", cls: "btn-sm btn-ghost" }))));
}
// What it does, in the sentence every screen gives instead of a step; its
// first sentence in bold for a strip.
export function autoSays(S, bold = false) {
  const u = updateView(S);
  const b = (t) => (bold ? `**${t}**` : t);
  if (autoRestart(S) && restartFor(u.auto.waiting_for)) return `${b(`Restart Windows to finish installing ${restartFor(u.auto.waiting_for)}.`)} Until then this computer runs ${runningVersion(S)}.`;
  if (u.auto.state === "INSTALLING") return b(`This validator is installing ${u.latest} by itself now.`);
  // Paused: no duty to wait for (node_api::install::restart_gap), and
  // signing stays as the holder left it.
  // Within 15 minutes only once it is downloaded and checked.
  // Past this release's date, or listed unsafe, it shouldn't wait: Update
  // now is the faster way.
  const passed = pastDue(S);
  // Past the date the node counts it as needing you, paused too: the step.
  if (S.status && S.status.signing_paused) return `${b(`This validator installs ${u.latest} by itself ${u.auto.state === "READY" ? "within 15 minutes" : "once it's downloaded"}.`)} Signing stays paused until you resume it.${passed ? " Update now from the Update page." : ""}`;
  // "No daily signatures" only past the horizon, which stops them; the
  // node still votes until the block that applies that day.
  // Past the horizon no day's vote comes to wait for (rc.25), nor once the
  // update comes first (0.31.1): past the list's deadline, or the chain
  // stopped as this release is too old. It keeps signing until it is in.
  const said = tr`${b(`This validator installs ${u.latest} by itself${updateComesFirst(S) ? "" : ", after the day's vote"}.`)} Until then ${runningVersion(S)} ${signsNoMore(S) ? "makes no daily signatures" : "keeps signing"}.`;
  return passed || u.unsafe_reason ? `${said} Update now from the Update page.` : said;
}
// Why a newer release doesn't install by itself, for as long as it doesn't
// (AutoView.refused: ROLLED_BACK, FAILED, BY_HAND); from a node before it,
// the updater's last result while Today shows it. Null: no such reason.
export function autoRefused(S) {
  const u = updateView(S);
  const a = u && u.auto;
  if (!a || !u.newer || !u.latest) return null;
  if (a.refused && a.refused.version === u.latest) return a.refused.why;
  return a.last && a.last.to === u.latest && a.last.outcome !== "UPDATED" ? a.last.outcome : null;
}
// The node's words for a ready release waiting on the day's vote
// (node_api::install::VOTE_WAIT), for an install Windows finishes at its
// next start (service_sm::auto::RESTART_WAIT), and for a ready release the
// updater hasn't run for (validator autodl.rs NO_UPDATER).
export const VOTE_WAIT = "It installs once the day's vote is sent.";
export const RESTART_WAIT = "Restart Windows to finish installing ";
// The release Windows' restart finishes, from the updater's line
// (service_sm::auto::restart_wait), or null.
export const restartFor = (w) => (typeof w === "string" && w.startsWith(RESTART_WAIT) ? w.slice(RESTART_WAIT.length).replace(/\.$/, "") : null);
export const restartWait = (to) => `${RESTART_WAIT}${to}.`;
export const NO_UPDATER = "Restart this computer to install it. Updates install from a separate program that hasn't run here for an hour.";
// The list's own words (a reason, a note) as a sentence of the page: first
// letter up, a full stop at the end.
export function sentence(t) {
  const s = String(t || "").trim();
  if (!s) return "";
  const c = s.charAt(0).toUpperCase() + s.slice(1);
  return /[.?!]$/.test(c) ? c : `${c}.`;
}
// The download page as people type it: 6529.io/validator.
export const downloadPage = (u) => String((u && u.download_url) || "6529.io/validator").replace(/^https?:\/\//, "").replace(/\/+$/, "");

// Whether a release listed unsafe signs wrong, by the list's own reason
// (rc.10: never tell people to pause unless the release can sign
// wrong): a wrong day, result or root, a day signed twice. Then pausing
// protects the account, and the page offers Pause signing; for any other
// reason (it can't follow a change, it stops working) the step is to
// update. docs/releases-feed.md §7 says how to word a reason.
const WRONG = /\bsign(?:s|ed|ing)?\b[^.]*\b(?:wrong|incorrect|twice)\b|\bvotes?\b[^.]*\b(?:wrong|incorrect|twice)\b|\b(?:wrong|incorrect|double)\b[^.]*\b(?:signatures?|votes?|results?|roots?|days?)\b/i;
export const signsWrong = (S) => { const u = updateView(S); return !!(u && u.unsafe_reason && WRONG.test(String(u.unsafe_reason))); };
// The list's deadline for this release (a version below its
// min_supported), when it has one: "Sun 8 Nov, 00:00 UTC". Never the
// horizon a build was made with.
export function dueWhen(S) {
  const d = updateDue(S);
  return d ? `${localDate(d.at)}, ${here(d.at)}` : null;
}

// The red strip for an urgent update or an unsafe release, on every page
// but Update itself (app.js): the version and the reason on one line, its
// short form on a phone. It outranks the 11-day strip, never stacks on it.
// The Pause button sits in the strip itself (readers had
// to find it on another page), what pausing does is said beside it, and an
// urgent update says the release keeps working until then.
// What to do about an urgent update or an unsafe release, in one sentence
// for the strip and Today's action slot (the step after
// the threat; the cause and what it can cost are on the Update page).
// An urgent update past the horizon: the one phrase (rc.25).
export const URGENT_PAST = "Update now. Until then this release makes no daily signatures.";
export function updateStep(S, named = false) {
  const u = updateView(S);
  const paused = !!(S.status && S.status.signing_paused);
  // Not a newest release 6529's list marks unsafe itself: no fix yet.
  const fix = u.newer && u.latest && !u.latest_unsafe ? u.latest : null;
  // rc.10: a deadline from the list is the step's own date, said plainly.
  const by = dueWhen(S);
  // named: away from the strip that names the version (Today's slot).
  // A release that installs by itself needs no step, unless the step is
  // to pause a release that can sign wrong (docs/releases-feed.md
  // section 10).
  // A restart only the holder can do comes first (pause first where the
  // release can sign wrong).
  const rs = restartStep(S);
  if (rs) return u.unsafe_reason && signsWrong(S) && !paused ? tr`Press Pause signing now, then ${rs.charAt(0).toLowerCase()}${rs.slice(1)}` : rs;
  const image = imageRestart(u);
  if (image) return signsWrong(S) && !paused ? `Press Pause signing now. ${image}` : image;
  if (u.install === "appimage" && autoNextStep(S) && !(signsWrong(S) && !paused)) {
    return `Once ${u.latest} is ready, stop the validator between votes and reopen the AppImage.`;
  }
  if (autoHandles(S)) return autoSays(S);
  // The updater goes back, or checks the release before: what it does,
  // never a step to install the release it left (Update says the same).
  if (autoBusyElse(S) && u.newer && !backRestart(u.auto.waiting_for) && !(signsWrong(S) && !paused)) return busyWords(S);
  // It went back from the release here: the next one installs by itself.
  if (autoWentBack(S)) return wentBackWords(S);
  // The updater hasn't run for an hour: the two ways on.
  // On a Mac, the app (rc.26).
  if ((autoStalled(S) || macStalled(S)) && !(signsWrong(S) && !paused)) return named ? stalledStep(S).replace(/^It /, `${u.latest} `) : stalledStep(S);
  // Past the horizon, one phrase, Update now, and no daily signatures:
  // never "keeps signing" or a date gone by (rc.25).
  if (!u.unsafe_reason && signsNoMore(S)) return URGENT_PAST;
  if (!u.unsafe_reason) return by ? tr`Install ${named ? u.latest : "it"} before ${by}.` : tr`Install ${named ? u.latest : "it"} as soon as you can. Meanwhile this release keeps signing.`;
  // Unsafe for another reason than signing wrong: update, never pause.
  if (!signsWrong(S)) return fix ? tr`Install ${fix} ${by ? `before ${by}` : "now"}.` : tr("Install a fixed release once it's out.");
  if (paused) return fix ? tr`Signing is paused. Next, install ${fix}.` : tr("Signing is paused until a fixed release is out.");
  // The Update page's lede in the same words.
  // The fix installing by itself, or waiting for Windows' restart: pause
  // first, then what is left.
  const to = autoInstalls(S) && u.auto.state === "INSTALLING" ? restartFor(u.auto.waiting_for) : null;
  if (to && to !== u.current) return tr`Press Pause signing now, then restart Windows to finish installing ${to}.`;
  if (fix && autoInstalls(S) && u.auto.state === "INSTALLING" && !u.auto.waiting_for) return tr`Press Pause signing now. This validator is installing ${fix} by itself.`;
  return fix ? tr`Press Pause signing now, then install ${fix}.` : tr("Pause signing until a fixed release is out.");
}
// Pause signing, where it can sign (a key, not paused) and the page may act
// (opened by the app or its one-time link); the node answers, and the
// page's next status shows it paused.
export function pauseButton(S, cls = "btn-sm btn-primary") {
  const u = updateView(S);
  const st = S.status;
  const paused = !!(st && st.signing_paused);
  // Only where the release can sign wrong (rc.10).
  const canPause = !!u && signsWrong(S) && !paused && !!(st && st.keys && st.keys.length) && !!(S.session && S.session.mode === "node");
  return canPause ? h(`button.btn.${cls.split(" ").join(".")}`, { type: "button", onclick: async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    try {
      // Sent once more when the answer didn't arrive: a second pause
      // changes nothing (lib.js sendChecked).
      await sendChecked({ command: "pause_signing" }, { checking: () => { b.textContent = "Checking…"; } });
      b.textContent = tr("Paused");
      window.dispatchEvent(new Event("validator:rerender"));
    } catch (err) {
      b.disabled = false;
      b.textContent = err && err.status === 401 ? tr`Pause it on the ${machine(S).This} page` : tr("Try again");
    }
  } }, tr("Pause signing")) : null;
}
// A mixed install (rc.8): the validator program and its files come from
// different releases (B103: rc.5's program ran under rc.6's files), so the
// program names no release and counts as a development build. The
// service says so in run/progress.json (crates/validator software.rs:
// run/progress.json build_kind MIXED; S.build, app.js). Red on every
// page, as an urgent update is: the release's installer puts them back
// together. Its development note is words for people, never matched: a
// file without build_kind is from before it and is warned once.
export const mixedInstall = (S) => {
  const b = S && S.build;
  if (!b) return false;
  if (b.kind == null) {
    missingField("progress.build_kind");
    return false;
  }
  return b.kind === "MIXED";
};
const MIXED_FIX = { win: ["run the installer again", "installer", "run it"], mac: ["install the app again", "app", "install it"], linux: ["install the package again", "package", "install it"] };
export const mixedFix = (O) => MIXED_FIX[O.os] || MIXED_FIX.linux;
export const mixedHead = (O) => `Mixed install: ${mixedFix(O)[0]}.`;
export const mixedWhy = (S, O) => tr`${O.This}'s validator program and its files come from different releases. The ${mixedFix(O)[1]} from ${downloadPage(updateView(S))} puts them back together.`;
export function mixedBanner(S) {
  if (!mixedInstall(S)) return null;
  const O = machine(S);
  return h("div.banner.need", { role: "alert", id: "mixed-install" }, h("div.wrap", icon("alert", "g"),
    h("span.long", rich(`**${mixedHead(O)}** ${mixedWhy(S, O)}`)), h("span.short", rich(`**${mixedHead(O)}**`))));
}
// Today's action slot under it: the step, never "Nothing to do."
export function mixedAct(S, O) {
  return h("div.updateact", h("p.small", tr`Download the ${mixedFix(O)[1]} from ${downloadPage(updateView(S))} and ${mixedFix(O)[2]} again.`));
}
// o.noStep: Today, whose action slot says the step with its buttons, so
// the strip says only what and why (14 Nov: the same sentence and
// button twice on one screen).
export function updateBanner(S, o = {}) {
  if (!urgentUpdate(S)) return null;
  const u = updateView(S);
  const cur = runningVersion(S);
  const unsafe = !!u.unsafe_reason;
  // The version and the step, then the buttons (55 words
  // in a banner, and the step after the threat).
  // rc.10: where pausing isn't the step, the strip also says what's
  // wrong (the step first, then why).
  const step = o.noStep ? "" : updateStep(S);
  const long = !unsafe ? `**${u.latest} is an urgent update.** ${u.reason ? `${sentence(u.reason)} ` : ""}${step}`.trim()
    : `**${cur} is listed as unsafe.**${step ? ` ${step}` : ""}${signsWrong(S) ? "" : ` ${sentence(u.unsafe_reason)}`}`;
  const short = unsafe ? `**${cur} is listed as unsafe.**` : `**${u.latest} is an urgent update.**`;
  const pause = pauseButton(S);
  // No step to take here: the button only opens Update.
  const quiet = pause || noUpdateStep(S);
  return h("div.banner.need", { role: "alert", id: "update-urgent" }, h("div.wrap", icon("alert", "g"),
    h("span.long", rich(long)), h("span.short", rich(short)),
    o.noStep ? null : h("div.act", pause, btn(tr("Update"), { href: "/update", cls: `btn-sm ${quiet ? "btn-ghost" : "btn-primary"}` }))));
}
// Today's action slot while an urgent update or an unsafe release is
// listed: the strip's step and its buttons, never "Nothing to do." under a
// red strip (blocker).
export function updateAct(S) {
  const pause = pauseButton(S, "btn-primary");
  const quiet = pause || noUpdateStep(S);
  return h("div.updateact", h("p.small", updateStep(S, true)), h("div.btns.mt12", pause, btn(tr("Update"), { href: "/update", cls: quiet ? "btn-ghost" : "btn-primary", arrow: !quiet })));
}
// An urgent release with nothing for the holder to install: the updater
// went back from it, or is busy with the release before.
export function noUpdateStep(S) {
  const u = updateView(S);
  return !u.unsafe_reason && (autoWentBack(S) || (autoBusyElse(S) && !backRestart(u.auto.waiting_for)));
}
// The list's deadline needs the holder only once there is something to
// install ("1 needs you before Tue 1 Dec" beside an
// install that couldn't happen yet). The horizon's line needs the holder
// until seen, whatever automatic updates do (rc.25). The top bar
// counts it, and Today says it.
export function deadlineNeeds(S) {
  const u = updateView(S);
  const d = deadline(S);
  // Past the date, one that installs by itself has a step too: Update now
  // signs again sooner.
  const installingNow = !!(u && u.auto && u.auto.state === "INSTALLING" && !u.auto.waiting_for);
  const listed = d.show && !!(u && u.newer && u.latest && !u.latest_unsafe) && (!autoHandles(S) || (d.passed && !installingNow)) && !autoWentBack(S) && !autoBusyElse(S) && !autoRestart(S);
  return listed || horizonNeeds(S);
}
// Today's action slot when automatic updates need the holder: Windows'
// restart, to finish an install or a way back, or a computer to restart
// because the updater hasn't run.
export function autoAct(S) {
  const u = updateView(S);
  const w = u.auto.waiting_for;
  const say = backRestart(w) ? `${runningVersion(S)} didn't run properly. ${w}`
    : autoRestart(S) ? `Restart Windows to finish installing ${restartFor(w) || u.latest}. Until then this computer runs ${runningVersion(S)}.` : stalledStep(S).replace(/^It /, `${u.latest} `);
  return h("div.updateact", h("p.small", say), h("div.btns.mt12", btn(tr("Update"), { href: "/update", cls: "btn-primary", arrow: true })));
}
// Today's action slot while it does: the strip's step and Update (final
// copy pass: "Nothing to do." under "Install 0.1.1 before Tue 1 Dec.").
export function dueAct(S) {
  const u = updateView(S);
  // The horizon's line: the node's alert, in its own words.
  const hz = horizonNeeds(S) ? horizonAlert(S) : null;
  const say = hz ? String(hz.message) : autoHandles(S) ? autoSays(S) : deadline(S).passed ? `Install ${u.latest} now.` : `Install ${u.latest} before ${dayDate(dueDay(S))}.`;
  return h("div.updateact", h("p.small", say), h("div.btns.mt12", btn(tr("Update"), { href: "/update", cls: "btn-primary", arrow: true })));
}
// Where automatic time is turned on, on this system: the CLI's words
// (validator status.rs clock_fix), on Today and in History's alert.
export const clockFix = (O) => (O.os === "mac" ? "Turn on automatic time in System Settings › General › Date & Time."
  : O.os === "win" ? "Turn on automatic time in Settings › Time & language." : "Turn on automatic time (timedatectl set-ntp true).");
// Whether an alert needs the holder: the node's own word for it
// (alerts[].needs_you, from the node's one table, the CLI's exit 5 and
// the tray's too), never a list kept here or its message read (inventory
// D7, LB7, LB16).
export const alertNeeds = (a) => {
  if (!a || a.acknowledged) return false;
  if (a.needs_you == null) missingField("alerts[].needs_you");
  return a.needs_you === true;
};
// The release check's own codes, which their strips say: no nav dot.
const UPDATE_ALERTS = ["UPDATE_AVAILABLE", "UPDATE_URGENT", "UNSAFE_RELEASE", "UPDATE_DEADLINE"];
// The top bar's count.
export const needsYou = (alerts) => (alerts || []).filter((a) => !UPDATE_ALERTS.includes(a.code) && alertNeeds(a)).length;
// What the holder has to do now, if anything: the one rule behind every
// "Nothing to do." (Today, the page after authorizing, This computer).
// Final copy pass (c6f7b44): an urgent or unsafe release, a newer one due
// before the update date, an alert that needs the holder. rc.5:
// paused signing too ("Nothing to do" under "You're a validator" while
// paused was false). Paused is the holder's own choice, so the top bar
// doesn't count it: it says Paused, and the step is Resume.
export function holderStep(S) {
  const st = S && S.status;
  if (!st) return null;
  if (urgentUpdate(S)) return "urgent";
  if (mixedInstall(S)) return "mixed";
  // Automatic updates wait on the holder: a restart.
  if (autoStalled(S) || macStalled(S) || autoRestart(S)) return "auto";
  if (deadlineNeeds(S)) return "due";
  if (needsYou(st.alerts) > 0) return "alert";
  if (st.signing_paused) return "paused";
  return null;
}
// The node paused signing itself: its saved settings couldn't be read, so
// it went back to the defaults (safety lane, node.rs SETTINGS).
export const settingsLost = (st) => ((st && st.alerts) || []).some((a) => a.code === "SETTINGS");
// Still to check (the node's needs_you), not only acknowledged.
const settingsNeeds = (st) => ((st && st.alerts) || []).some((a) => a.code === "SETTINGS" && alertNeeds(a));
// The clock that can't be checked, past the hour the node gives it (its
// CLOCK alert at AL3 needs the holder).
const clockHeld = (st) => ((st && st.alerts) || []).some((a) => a.code === "CLOCK" && a.level === "AL3" && alertNeeds(a));
// Resume, the one action while signing is paused.
export const resumeButton = (A, cls) => btn("Resume", { cls, icon: "dot", on: () => A.control({ command: "resume_signing" }, "Signing resumed.") });
// The action slot while paused: what it means for signing, and Resume.
// `ghost`: beside another primary step (one primary button per screen).
export function resumeAct(S, A, O, ghost) {
  return h("div.pausedact.mt16", h("p.small", tr`Signing is paused. ${O.This} signs again once you resume.`), h("div.btns.mt12", resumeButton(A, ghost ? "btn-ghost" : undefined)));
}

// ---------------------------------------------------------------- what the network and the wallet have done
// A test network (devnet): a banner on every screen and a Practice tag;
// every state underneath is the real one (UI-SPEC §6 step 1: "then
// continue").
export const isTest = (S) => !!(S.status && S.status.network && S.status.network.kind === "devnet") || (S.session && S.session.network === "devnet");
// The grant page has no status: the session names the chain (routes.rs).
export const testName = (S) => String((S.status && S.status.network.chain_id) || (S.session && S.session.chain_id) || "").replace(/^6529-validator-devnet-/, "") || "local";
// The eyebrow's tag on the demo's made-up days. A test network has its
// striped strip on every screen, so its eyebrows carry no Practice tag too
// (three tags wrapped to a second row at 390).
export const dayTag = (S, day) => exampleTag(S, day);
// The tag on the network's first day (rc.8: "you need to make this
// clearer"; "Day one" read as the holder's own first day).
export const DAY_ONE_TAG = "The network's first day";
// The certificate's count, plainly the whole network's, in
// plain words (rc.8: "Keys that signed, whole network" was "oddly
// awkward"): "Validators that signed 4 of 4", "across the network".
export const NET_KEYS = "Validators that signed";
export const NET_KEYS_SUB = "across the network";

// The network's day one: mainnet's from the release; a test network's from
// its genesis (NetworkView.first_day, which a devnet node takes from its
// devnet.toml). Unknown on a test network that doesn't say: then nothing is
// called day one.
export function networkFirstDay(S) {
  const f = S.network && S.network.first_day;
  // On mainnet the node's own answer when it is sure (it ran before that
  // day's window opened: NetworkView.first_day_exact), else the release's:
  // on chain 2 its own first day (D168), never chain 1's Sun 1 Nov while
  // the network view loads.
  if (!isTest(S)) return f != null && S.network.first_day_exact ? f : chainNumber(S) >= 2 && signedFrom(S) != null ? signedFrom(S) : MAINNET_FIRST_DAY;
  return f != null ? f : null;
}

// Day one's own rule (P53 §6.2): the network's first day had no day
// before, so only the accounts that sign it take part, and its base is the
// TDH that took part. A later chain's first day is an ordinary day
// (the network D168: chain 1's lease carries into chain 2), so on it the
// past week counts as on any other day. The day's name stays the network's
// first day either way (networkFirstDay).
export const dayOneRule = (S, day) => day != null && day === networkFirstDay(S) && signedFrom(S) !== day;

// Which chain of the network this node runs: "6529-validator-2" is 2, any
// chain ID without a number 1.
export function chainNumber(S) {
  const id = String((S.status && S.status.network && S.status.network.chain_id) || "");
  const m = /-(\d+)$/.exec(id);
  return m ? Number(m[1]) : 1;
}

// The day signed TDH starts (the network D168): chain 2's first day, on
// mainnet Sunday 8 November 2026, cycle 20765. null on a network with one
// chain.
export function signedFrom(S) {
  const n = S.status && S.status.network;
  return n && n.signed_tdh_from != null ? n.signed_tdh_from : null;
}
// Whether a day's total counts the two burn addresses: only a day from
// signed TDH on (the chain that keeps them, node-api network.rs sinks()).
// One TDH, burn addresses included, and no second figure (WRITING.md
// rule 19): a total from any other day, or from a network with one chain,
// is shown nowhere. This needs nothing from the node, whose chain 1 still
// leaves them out.
export function countsBurns(S, day) {
  const from = signedFrom(S);
  return from != null && day != null && day >= from;
}

// Before the day signed TDH starts, one quiet line at the top of Today
// (the network D168; rc.9), so no holder is
// surprised that day: when, from the network's own field, never a fixed
// "Sunday", so a test network reads right; the rest behind its How?. Gone
// from that day on. Its words are the one named exception to Today's
// budgets, while it shows (tools/budgets.mjs EXEMPT).
export const SWITCH_HOW = "It starts again with the correct totals. This validator switches by itself, so there is nothing to do.";
export function switchNotice(S) {
  const from = signedFrom(S);
  if (from == null || !S.status || S.status.today >= from) return null;
  const t = from * DAY;
  return { from, line: tr`Signed TDH restarts ${localDate(t)}, ${here(t)}.` };
}

// What happened to the days before signed TDH started (rc.9: "a
// small note ... explaining what happened and what the plan is"), behind a
// How? where past days are shown: History's calendar and Network's last
// days. Before the switch day, what will happen; from it, what did.
export function pastDaysHow(S) {
  const from = signedFrom(S);
  if (from == null) return null;
  const d = dayDate(from);
  return S.status.today < from
    ? howBox(tr`Until ${d} the daily totals leave out the two burn addresses. No holder's TDH or signature is affected. From then they count, and these test days are dropped.`, null, null, tr("About these test days"))
    : howBox(tr`Signed TDH started on ${d}. The test days before it left out the two burn addresses, so they were dropped. No holder's own TDH changed.`, null, null, tr`About the days before ${d}`);
}

// A certificate is final from its day's final_at on, whatever the node's
// flag says yet (at 20:34 the Network page still said "being
// signed ... final at 20:30").
export function finalNow(S, c) {
  if (!c) return false;
  if (isFinal(c)) return true;
  const now = S && S.now ? S.now() : null;
  return now != null && !(c.flags || []).includes("LATE") && now >= c.cycle_day * DAY + 19 * 3600 + 1800;
}

// This node has computed TDH itself: only then are its counts of accounts
// (NetworkView.next_accounts, its account answers) resolved against real
// weights (before weights every grant's wallet counted as an
// account).
export function hasWeights(S) {
  const st = S.status;
  if (!st) return false;
  if (st.account && st.account.tdh_source === "own") return true;
  return [...(st.cycles || []), ...(S.cycles || [])].some((r) => !!r.header && !!r.cycle_root);
}

// The keys and accounts authorized for tomorrow, only where this node can
// know them: keys once it has heard from another validator (with no peer it
// holds only its own grant), accounts once it has weights. Else null.
export function seatCounts(S) {
  const nw = S.network || {};
  const st = S.status;
  const g = latestGrant(S);
  const heard = !!(st && st.net.peers) || !!(g && g.seen_by);
  const keys = heard && nw.next_keys > 1 ? nw.next_keys : null;
  // Without weights the node counts every key it was sent, from any wallet:
  // a key from a wallet with no TDH never reaches the roster (
  // "one of the first 8 keys" where day one's roster held 5). Then the page
  // says "sent to this machine so far", never "authorized".
  const resolved = hasWeights(S);
  const accounts = keys && resolved && nw.next_accounts > 1 ? nw.next_accounts : null;
  return { keys, accounts, resolved };
}

// The keys this machine knows of for a day, in words that claim only what
// it can know: "5 keys are authorized for it so far" once it has weights,
// else "8 keys have reached this PC for it so far".
export function keysSoFar(sc, O, whose = "The next day's") {
  if (!sc.keys) return null;
  return sc.resolved ? `${whose} list has ${plural(sc.keys, "authorized key")} so far` : `${whose} list has ${plural(sc.keys, "key")} so far`;
}

// What keeps a node without the history from fetching it: no other
// validator yet, or only one where a node without a history checkpoint
// needs two (D130; the note says "waiting for two peers ... (1
// connected)"). With the release's checkpoint one is enough (D156: the
// history is taken only if it matches the checkpoint; its sources are
// shown, never counted).
export function joinBlocker(S) {
  const st = S.status;
  if (!st || torStuck(st)) return null;
  const peers = historyPeerCount(st);
  if (!st.net.peers || peers === 0) return "nopeers";
  // Short of a second validator only before the history is agreed, as
  // the readiness steps count it (peersToAsk): once agreed, its download
  // goes on from the one it has (display review, slice 2).
  if (peersToAsk(st) === 2 && peers < 2) return "onepeer";
  return null;
}

// The node's view of the history's peers (DataView.history_peers_*,
// history_waits_for_day). Until those fields land, a node says the
// same only in its note: read as before, and warned once (missingField),
// as data.connecting.why is.
const JOIN_NOTE = (st) => String((st && st.data && st.data.history_note) || "");
// How many validators the node needs to download the history: one with
// the release's history checkpoint, two without, at every stage until the
// history is held.
export const historyNeed = (st) => {
  const d = st && st.data;
  if (!d) return 1;
  if (d.history_peers_needed != null) return d.history_peers_needed;
  if (!/^waiting for two peers\b/i.test(JOIN_NOTE(st))) return 1;
  missingField("data.history_peers_needed", "the join's note");
  return 2;
};
// The validators the join counts while it waits for them (stage PEERS).
export const historyPeersConnected = (st) => {
  const d = st && st.data;
  if (!d) return null;
  if (d.history_peers_connected != null) return d.history_peers_connected;
  const m = /^waiting for (?:two peers|a peer)\b.*\((\d+) connected\)/i.exec(JOIN_NOTE(st));
  if (!m) return null;
  missingField("data.history_peers_connected", "the join's note");
  return Number(m[1]);
};
// The day whose certificate the join waits for (stage BEING_SIGNED).
export const historyWaitsFor = (st) => {
  const d = st && st.data;
  if (!d) return null;
  if (d.history_waits_for_day != null) return d.history_waits_for_day;
  const m = /^waiting for the certificate of cycle (\d+)/i.exec(JOIN_NOTE(st));
  if (!m) return null;
  missingField("data.history_waits_for_day", "the join's note");
  return Number(m[1]);
};
// The validators the history counts, one number for Today and the steps:
// the join's own count while it waits for them (stage PEERS), else those
// connected (review, slice 2c: "has one so far" beside "Connected to 3").
export const historyPeerCount = (st) => historyPeersConnected(st) ?? ((st && st.net && st.net.peers) || 0);
// The validators to be connected to before the history is agreed: the
// join's need while it asks, one after (a download goes on from one).
export const peersToAsk = (st) => (st && !historyHeld(st) && ASKING_STAGES.includes(st.data.history_stage) ? historyNeed(st) : 1);

// Every certificate this node holds or has heard of, partial or final: the
// network's recent list and every record. Release-night copy switches on
// these, never on today + 1 (the first day slid forward
// every day on a node that had no certificate yet).
export function netFacts(S) {
  const st = S.status;
  const certs = [];
  for (const c of (S.network && S.network.recent) || []) certs.push(c);
  for (const r of [...(st.cycles || []), ...(S.cycles || [])]) for (const c of [r.certificate, ...(r.other_roots || [])]) if (c) certs.push(c);
  // The newest agreed day the node checked, also one it checked forward
  // from its history checkpoint before it has the history (B93).
  if (S.network && S.network.newest_agreed) certs.push(S.network.newest_agreed);
  // The node's own answer (NetworkView.first_day, latest_certified_day):
  // the earliest certificate it has held, kept across restarts, or a
  // devnet's genesis day; a certificate it held counts as one heard of.
  const nv = S.network || {};
  const days = certs.map((c) => c.cycle_day);
  if (nv.first_day != null) days.push(nv.first_day);
  const fin = certs.filter((c) => finalNow(S, c)).map((c) => c.cycle_day);
  const byDay = new Map();
  for (const c of certs) if (!byDay.has(c.cycle_day) || c.signed_weight > byDay.get(c.cycle_day).signed_weight || (isFinal(c) && !isFinal(byDay.get(c.cycle_day)))) byDay.set(c.cycle_day, c);
  return {
    // the network's day one (the release's, or a test network's genesis)
    day1: networkFirstDay(S),
    any: certs.length > 0 || nv.latest_certified_day != null,
    first: days.length ? Math.min(...days) : null,
    firstFinal: fin.length ? Math.min(...fin) : null,
    lastFinal: fin.length ? Math.max(...fin) : null,
    // the heaviest certificate per day, newest first
    days: [...byDay.values()].sort((a, b) => b.cycle_day - a.cycle_day),
  };
}

// The authorization of this computer's account (never a draft, and never
// a void one: two different grants of one version, so neither counts; the
// node's VOIDED): each of its current wallets' newest (greatest
// authVersion), then the greatest by (refBlockNumber, authVersion), as
// resolution ranks one wallet's grant against another's (P53 §5.3). Once
// the node knows the account's wallets (AccountView.wallets_known), a
// wallet that left it is none of them, so its old grants never stand for
// the account (rc.26: a tester's departed wallet showed as the account).
// A void grant is passed over for the wallet's one before it, where
// resolution counts none of that wallet's: the day's display model reads
// it so, and its vectors with it. The node's display/day.rs latest_grant
// is its twin, held to it by the shared vectors.
export function latestGrant(S) {
  const st = S.status;
  const a = st && st.account;
  const ws = a && a.wallets_known && a.wallets && a.wallets.length ? a.wallets : null;
  const member = (g) => !ws || !g.account || ws.some((w) => sameId(w, g.account));
  const all = [...((S.keys && S.keys.grants) || []), ...(a && a.account_grant ? [a.account_grant] : []), ...(a && a.latest_grant ? [a.latest_grant] : [])]
    .filter((g) => g && g.state !== "DRAFT" && g.state !== "VOIDED" && member(g));
  // Each wallet's newest: its greatest authVersion, as resolution takes it.
  const wallets = new Map();
  for (const g of all) {
    const k = String(g.account || "").toLowerCase();
    const v = Number(g.auth_version) || 0;
    const w = wallets.get(k);
    if (!w || v > w.top) wallets.set(k, { top: v, first: g });
  }
  const rank = (g) => [Number(g.ref_block_number) || 0, Number(g.auth_version) || 0];
  // Then the greatest by (refBlockNumber, authVersion) across wallets; the
  // first of equals stays, as the node's fold keeps it.
  return [...wallets.values()].map((w) => w.first).reduce((best, g) => {
    if (!best) return g;
    const [b0, b1] = rank(best);
    const [g0, g1] = rank(g);
    return g0 > b0 || (g0 === b0 && g1 > b1) ? g : best;
  }, null);
}
// The wallets that left this computer's account and still list one of its
// keys (AccountView.departed, rc.26).
export const departedWallets = (S) => ((S.status && S.status.account && S.status.account.departed) || []);
export const isDeparted = (S, w) => !!w && departedWallets(S).some((d) => sameId(d, w));
const sameId = (a, b) => String(a || "").toLowerCase() === String(b || "").toLowerCase();

// ---------------------------------------------------------------- the newest agreed day (B91, B93)
// This machine can't check a day itself yet: it has no history, or the
// node says it doesn't hold it.
// Whether this computer holds the history and has checked it: the node's
// one answer (data.history_held, inventory D4), never rebuilt here from
// data.history, the stage or the network poll.
export const historyHeld = (st) => {
  const d = st && st.data;
  if (d && d.history_held == null) missingField("data.history_held");
  return !!(d && d.history_held);
};
export const catchingUp = (S) => { const st = S.status; return !!st && !historyHeld(st); };
// The certificate of `day` the node checked forward from its history
// checkpoint, through each day's signers, before it has the history
// (NetworkView.newest_agreed with newest_agreed_checkpoint), else null.
export function chainCert(S, day) {
  const nw = S.network || {};
  const a = nw.newest_agreed;
  return a && a.cycle_day === day && nw.newest_agreed_checkpoint != null ? a : null;
}
function checkedAgreement(c) {
  return c.verified_here !== false && isFinal(c) && c.level === "STRONG";
}
// The newest day the network agreed on that this machine has checked: a
// final Strong certificate it holds, or the node's newest agreed day.
export function newestAgreed(S) {
  const days = netFacts(S).days.filter(checkedAgreement).map((c) => c.cycle_day);
  return days.length ? Math.max(...days) : null;
}
// The day a ring shows (B91: a joining PC's ring showed the newest day it
// held, two days old, with nothing to say so): `day`, unless this machine
// is still catching up and holds no checked certificate of it; then the
// newest day the network agreed on that it has checked.
export function ringDay(S, day) {
  if (!catchingUp(S)) return day;
  if (netFacts(S).days.some((c) => c.cycle_day === day && c.verified_here !== false)) return day;
  const a = newestAgreed(S);
  return a != null ? a : day;
}

export const listsKey = (g, me) => !!(g && me && (g.keys || []).some(([id]) => sameId(id, me.key.key_id)));
// Whether an authorization ever listed this key: the node's REMOVED
// standing, or a signed grant this page holds. Today and Keys say "no
// longer in your authorization" only then, else "not ... yet" (a new computer's key read as dropped).
export const onceListed = (S, me) => !!me && (me.standing === "REMOVED" || ((S.keys && S.keys.grants) || []).some((x) => x && x.state !== "DRAFT" && listsKey(x, me)));

// KeyView.standing values under which the key's counts_from_day is its
// authorization's day.
const COUNTED = ["AUTHORIZED", "AUTHORIZED_LATER", "NOT_COUNTED"];
// A key's reasons for a day that was never its own to sign: no grant, a
// grant that counts later, before this validator first ran, before it had
// its history. Never a "no vote".
export const NOT_ITS_DAY = ["NOT_GRANTED", "BEFORE_GRANT", "BEFORE_START", "BEFORE_HISTORY"];

// The day this machine's key counts from, one source for every screen:
// the newest authorization that lists it (or the one just signed here),
// never before the network's first certificate (a grant made before the
// network existed counts from its first day).
export function countsFrom(S) {
  const st = S.status;
  const me = st.keys[0] || null;
  const g = latestGrant(S);
  let from = null;
  // The node's own answer (KeyView.counts_from_day): the same day its
  // grant views and its CLI give.
  if (me && me.counts_from_day != null && COUNTED.includes(me.standing)) from = me.counts_from_day;
  else if (listsKey(g, me) && g.effective_from_day) from = g.effective_from_day;
  const lg = S.lastGrant;
  if (lg && lg.effective_from_day && (!g || (lg.version || 0) >= g.auth_version) && (!lg.keys || !me || lg.keys.some((k) => keyCode(k.pubkey) === keyCode(me.key.pubkey)))) from = lg.effective_from_day;
  // Listed without a break since an earlier authorization's day (B90,
  // KeyView.listed_since_day): the key counts from that day, though its
  // newest authorization counts from a later one.
  if (from != null && me && me.listed_since_day != null && COUNTED.includes(me.standing)) from = Math.min(from, me.listed_since_day);
  if (from == null) return null;
  // A day this node holds with no certificate at all, before the network's
  // first one (the weights-only day), isn't a day the key counted on.
  const net = netFacts(S);
  const held = [...(st.cycles || []), ...(S.cycles || [])].find((r) => r.day === from);
  return held && !held.certificate && net.first != null && net.first > from ? net.first : from;
}
// The day an authorization counts from, in words. Before this node holds
// the history it knows no block the day was cut at, so a day after the
// network's first is only the latest it can count from (one
// grant read "from Mon 2 Nov" on import and "since Sun 1 Nov" once the
// history checked out): "Mon 2 Nov or earlier".
export function fromWords(S, day) {
  if (day == null) return null;
  return `${dayDate(day)}${fromSure(S, day) ? "" : " at the latest"}`;
}
// Whether this node can name the day an authorization counts from for
// sure; else the day is the latest it can be, and the node settles it once
// it has the history (node standing.rs: it never moves later).
export function fromSure(S, day) {
  const st = S.status;
  const noHistory = !!st && !historyHeld(st);
  const d1 = networkFirstDay(S);
  if (!(noHistory && d1 != null && day != null && day > d1)) return true;
  // The node's own word, where it gives one (KeyView.counts_from_settled,
  // GrantView.effective_from_settled: standing.rs GrantDay.certain).
  const me = st && st.keys && st.keys[0];
  if (me && me.counts_from_day === day && me.counts_from_settled != null) return !!me.counts_from_settled;
  const g = latestGrant(S);
  if (g && g.effective_from_day === day && g.effective_from_settled != null) return !!g.effective_from_settled;
  // A grant refers to the newest block final when it was drafted, about
  // 15 minutes old by then (P53 §5.3, standing.rs). One this node held more
  // than half an hour into the day before `day` was drafted after that
  // day's snapshot block, so it counts from `day` itself: only an
  // authorization signed in the first minutes of a day can count a day
  // earlier ("or earlier" for every grant read as "so
  // when does it count?").
  const held = [g, S.lastGrant].filter((x) => x && x.received_unix != null && x.effective_from_day === day).map((x) => x.received_unix);
  return held.some((t) => t >= (day - 1) * DAY + 1800);
}
// The day an authorization counts from, as the steps and the receipt say
// it. A day not settled yet can only come one day earlier (standing.rs),
// so the two days, by name ("Mon 2 Nov at the latest"
// read as "does it count or not?": "or earlier" read as "so when
// does it count?"). fromWords keeps "at the latest" for a key that stops,
// where it reads plainly.
export function countsFromWords(S, day) {
  if (day == null) return null;
  return fromSure(S, day) ? dayDate(day) : `${dayDate(day - 1)} or ${dayDate(day)}`;
}
// The same with the note a reader needs when it isn't settled: "Sun 1 Nov
// or Mon 2 Nov. This Mac works out which once it has the history."
export function fromSentence(S, day, O) {
  if (day == null) return null;
  return fromSure(S, day) ? dayDate(day) : `${countsFromWords(S, day)}. ${(O || machine(S)).This} works out which once it has the history.`;
}
// This machine's role, in the words of 2026-11-01: a Signer has a
// key a wallet authorized; every other install is a Watcher, which follows
// and checks the network without signing. The node names it
// (StatusSnapshot.role, D156): a Signer while a key of it counts today; a
// machine without one is the Sentry or Bootstrap its operator declared
// (`[node] role`), else a Watcher. A status from an older build has no
// role, and the keys say.
export function roleOf(S) {
  const st = S.status;
  const ended = st.keys.some((k) => k.standing === "ENDED");
  const watcher = { role: "Watcher", words: ended ? tr("Watcher (its authorization was withdrawn)") : tr("Watcher (not signing yet)") };
  // While its key waits for the history, one line whatever the node calls
  // it ("Watcher until Sun 1 Nov" beside "Its first
  // signature is Mon 2 Nov or later", and "Signer, getting ready" on one
  // computer beside "Watcher until Mon 2 Nov" on another, for one state).
  // `ready` marks it, so a page shows these words and no role of its own.
  // Not held also while it is imported and checked: "Getting ready", as
  // This computer and the CLI say (inventory D4).
  const noHistory = !!st.data && !historyHeld(st);
  const getting = () => ({ words: tr("Getting ready to sign"), sub: firstSignLine(S, machine(S), { it: true }), ready: true });
  if (st.role) {
    const named = { SIGNER: "Signer", SENTRY: "Sentry", BOOTSTRAP: "Bootstrap" }[st.role];
    // The node names a machine a Signer once its key's authorization
    // counts, before it has the history to sign with (api.rs role, D156: "It computes TDH and signs each day" on a Signer
    // that couldn't sign yet). sub: the line under the role, in words true
    // of now.
    if (named === "Signer" && noHistory) return { role: named, ...getting() };
    if (named) return { role: named, words: named };
    // A key an earlier authorization already lists signs now, whatever its
    // newest one's day (B90: never a computer that signs shown as waiting).
    const since = (k) => k.listed_since_day != null && k.listed_since_day <= st.today;
    if (st.keys.some((k) => k.standing === "AUTHORIZED_LATER" && since(k))) return noHistory ? { role: "Signer", ...getting() } : { role: "Signer", words: tr("Signer") };
    const later = st.keys.find((k) => k.standing === "AUTHORIZED_LATER" && k.counts_from_day != null);
    // A key that counts from a later day (B76): "Watcher until <day>" once
    // it has the history, its first signature that day (
    // "It becomes a Signer on Sun 1 Nov" beside "its first signature is
    // Mon 2 Nov or later").
    if (later) {
      if (noHistory) return { role: "Watcher", from: later.counts_from_day, ...getting() };
      const when = dayDate(later.counts_from_day);
      return { role: "Watcher", words: tr`Watcher until ${when}`, from: later.counts_from_day, sub: firstSignLine(S, machine(S), { it: true }) };
    }
    return watcher;
  }
  if (st.keys.length && authorized(S)) return { role: "Signer", words: tr("Signer") };
  return watcher;
}
// Authorized, and the key's newest authorization lists it.
export const authorized = (S) => { const me = S.status.keys[0]; return !!(me && (me.granted_for || COUNTED.includes(me.standing) || listsKey(latestGrant(S), me) || (S.lastGrant && S.lastGrant.effective_from_day))); };

// The day of this machine's first signature: the day its authorization
// counts from, never a day whose window has closed. A node without the
// history can't sign before the network's first final certificate, which
// comes at the end of its day one at the earliest. Nothing is guessed past
// that: a node that isn't ready shows what it waits for (readiness), never
// a later date (2026-11-01: "why 2 days before helping check it").
export function firstSignDay(S) {
  const st = S.status;
  const from = countsFrom(S) || st.today + 1;
  const now = S.now ? S.now() : st.now_unix;
  const open = now < st.today * DAY + 19 * 3600;
  // Never today once its window has closed (B100).
  if (st.data.history !== "NONE") return Math.max(from, open ? st.today : st.today + 1);
  const net = netFacts(S);
  // A joiner signs as soon as the history checks out: today, while today's
  // window is still open (history "the day after" was wrong).
  const floor = net.firstFinal == null && net.day1 != null ? net.day1 + 1 : -Infinity;
  return Math.max(from, floor, open ? st.today : st.today + 1);
}
// Why an authorization counts from the day it does (P53 §5.3: a day counts
// the authorizations whose block is at or before its cutoff block, the
// last before 00:00 UTC; B92). B100: the exact rule, in set
// words. "Each day's keys are set at 00:00 UTC" told one holder their PC's
// first signature was Thu 5 Nov, when their authorization, signed just after
// 00:00 UTC, counted from Wed 4 Nov: a draft names the newest final block
// (api.rs draft, chain.latest_finalized), about 15 minutes old.
// The line says what is true whenever it shows (the authorization counts
// from a later day, so its block came after the latest snapshot); the rule
// itself is its How?.
export const DAY_KEYS = "Your authorization came after the latest snapshot";
export const DAY_KEYS_HOW = "An authorization counts from the first day whose snapshot, at 00:00 UTC, comes after the Ethereum block it names. The block is about 15 minutes old, so one signed at 00:05 UTC counts that day.";
// The rule's How?, where a first signature waits for a later day.
export function firstSignWhy(S) {
  const st = S.status;
  const from = countsFrom(S);
  // The node's own reason first, where it gives one (rc.10).
  const why = noteWhy(S, authNote(st.keys && st.keys[0]));
  return from != null && from > st.today && firstSignDay(S) === from ? howBox(why || DAY_KEYS_HOW, "keys", "authorize", tr("Why that day")) : null;
}
// The first signature as a fact (B92: "First signature Thu 5 Nov or
// later" read as a guess and a long wait): the day and the time, local
// then UTC, with why that day where the authorization counts from a later
// one. "Once it has the history" only where this machine can't be ready by
// then: that time has passed without the history, or the node's measured
// time left runs past it (DataView.blocks). o.it: "it" for the subject;
// o.noWhy: the time alone.
export function firstSignLine(S, O, o = {}) {
  const st = S.status;
  const now = S.now ? S.now() : st.now_unix;
  const day = firstSignDay(S);
  const at = day * DAY + 900;
  const from = countsFrom(S);
  const who = o.it ? "it" : O.this;
  const cap = (t) => t.charAt(0).toUpperCase() + t.slice(1);
  const b = st.data && st.data.blocks;
  const late = catchingUp(S) && (now >= at || !!(b && b.eta_secs != null && now + b.eta_secs > at));
  const close = day * DAY + 19 * 3600;
  if (late) return cap(`${who} signs ${dayDate(day)} once it has the history, before ${hereOn(close, day)}.`);
  // The date and the time of one instant, on one calendar (B134, a tester
  // at UTC-5: "signs Fri 6 Nov at about 19:15 your time (Fri 00:15 UTC)"
  // read as Friday evening): in UTC "tomorrow, Fri 6 Nov, at about 00:15
  // UTC"; in this computer's time "today, Thu 5 Nov, at about 19:15 your
  // time (Fri 00:15 UTC)".
  const rel = relAt(at, now);
  const name = rel === "today" || rel === "tomorrow" ? `${rel}, ${localDate(at)},` : localDate(at);
  // "Today at about 02:15" once 02:15 has passed: today still, before the
  // window closes, in the holder's own time (B100).
  const line = now >= at ? tr`${who} signs ${relDay(day, now) === "today" ? "today" : dayDate(day)}, before ${relDay(day, now) === "today" ? hereFrom(close, now) : hereOn(close, day)}.`
    : tr`${who} signs ${name} at about ${here(at)}.`;
  return !o.noWhy && from != null && from > st.today && day === from ? `${DAY_KEYS}, so ${line}` : cap(line);
}
// The same on a key's row, in a few words: "First signature Thu 5 Nov,
// about 02:15 your time (00:15 UTC)".
export function firstSignShort(S) {
  const st = S.status;
  const now = S.now ? S.now() : st.now_unix;
  const day = firstSignDay(S);
  const at = day * DAY + 900;
  if (catchingUp(S) && now >= at) return "First signature once it has the history";
  if (now >= at) return `First signature ${relDay(day, now) === "today" ? "today" : dayDate(day)}, before ${relDay(day, now) === "today" ? hereFrom(day * DAY + 19 * 3600, now) : hereOn(day * DAY + 19 * 3600, day)}`;
  // The instant's own date beside its time (B134).
  return `First signature ${localDate(at)}, about ${here(at)}`;
}

// ---------------------------------------------------------------- Ready to sign
// How close this machine is to signing, step by step, as the node measures
// it (2026-11-01: "i would not add a pessimistic delay. i would
// instead show a progress bar of how close we are to being able to sign").
// A step is done, now or wait. It shows a percentage or a count only where
// the node measures one, and a moving bar where it works without one.
const STAGE_WORDS = {
  PEERS: "Waiting for another validator to connect",
  FIRST_CERTIFICATE: "Waiting for the network's first final certificate",
  BEING_SIGNED: "Waiting for the newest certificate to be final",
  ASKING: "Asking other validators for the newest day they agreed on",
  DOWNLOADING: "Downloading the agreed history from other validators",
  CHECKING: "Checking the download against what the network agreed on",
  REBUILDING: "Rebuilding the agreed day here, to get the network's result",
  BLOCKS: "Checking the Ethereum blocks since the agreed day",
  FULL_CHECK: "Checking the whole history against Ethereum",
};
const ASKING_STAGES = ["PEERS", "FIRST_CERTIFICATE", "BEING_SIGNED", "ASKING"];

// The node's history stage (DataView.history_stage), or the same read from
// an older node's note and progress; null once the history is held.
export function historyStage(S) {
  const d = S.status.data;
  if (d.history_stage) return d.history_stage;
  // Held, or a node of this release between two stages: none.
  return null;
}

// How old the newest checked Ethereum block is: by the block's own time
// (DataView.anchor_block_unix), else since this node first
// saw it (anchor_age_secs, an older node).
export function blockAge(st, now) {
  const d = st && st.data;
  if (!d) return null;
  if (d.anchor_block_unix != null) return Math.max(0, (now != null ? now : st.now_unix) - d.anchor_block_unix);
  return d.anchor_age_secs != null ? d.anchor_age_secs : null;
}

// The safety lane's GRANT_CHANGED (node grant_watch.rs): the newest one
// that needs the holder, Today's state while there is one (node_api
// display::day).
export function grantChangedAlert(st) {
  return ((st && st.alerts) || []).filter((a) => a.code === "GRANT_CHANGED" && alertNeeds(a))
    .sort((a, b) => (b.cycle_day || 0) - (a.cycle_day || 0) || (b.raised_unix || 0) - (a.raised_unix || 0))[0] || null;
}
// Its words as a headline and a lede, as validator status says them
// (status.rs grant_changed_words): changed, the node's facts after its
// first sentence; back to an earlier one, which wallet signed it and what
// no longer counts; gone, the day the keys stop signing, then why. Words
// of another shape keep the headline alone.
export const GRANT_CHANGED_HEAD = "Your authorization changed, not on this computer.";
export const GRANT_BACK_HEAD = "An earlier authorization counts again.";
// Changed more than once that day (the node adds each change's words to
// the day's alert, keeping the first and the latest): the latest's words,
// and "again" in the headline.
export const GRANT_AGAIN_HEAD = "Your authorization changed again, not here.";
// The node's words (grant_watch.rs), "account" today, "identity" later.
const GRANT_BACK_RX = /^Your (?:account|identity)'s authorization changed back to an earlier one, /;
// Who else it could be, in ten words, for every shape of it (one wallet
// or two): That was me beside it says the other way (Today's answer within
// 40 words; History's row says the same).
export const GRANT_CHANGED_WHO = "If it wasn't you, someone has one of your wallets.";
export const GRANT_CHANGED_DISMISSED = "Dismissed. A later change of your identity's authorization shows here again.";
// The node's grant alert (grant_watch.rs) in the page's words: it still
// says "account" where the page says "identity". Every sentence of it the
// page shows goes through here first.
export function grantIdentityWords(message) {
  return String(message || "")
    .replace(/\bYour account's authorization\b/g, "Your identity's authorization")
    .replace(/\bYour account has no authorization\b/g, "Your identity has no authorization")
    .replace(/\bYour account split on ([^:.]*?) into (\w+) accounts:/g, "Your identity split on $1 into $2 identities:")
    .replace(/\b(Wallets? [^.]*? left) your account on\b/g, "$1 your identity on")
    .replace(/\bThis is the account of\b/g, "This is the identity of");
}
// Each change of a day's alert, in order (node grant_watch.rs words,
// added_to): a change starts "Your account" (changed, back, gone, split)
// or "Wallet(s) ... left your account", or "identity" in either place once
// the node says it. (No lookbehind: Safari 14.)
export function grantSegments(message) {
  const m = String(message || "");
  const out = [];
  let start = 0;
  for (let i = m.indexOf(". "); i >= 0; i = m.indexOf(". ", i + 2)) {
    if (/^(?:Your (?:account|identity)|Wallets? [^.]*? left your (?:account|identity))/.test(m.slice(i + 2))) {
      out.push(m.slice(start, i + 1).trim());
      start = i + 2;
    }
  }
  out.push(m.slice(start).trim());
  return out.filter(Boolean);
}
// The change Today and validator status lead with: a split of the
// account, which comes first, else the latest (what holds now). `many`:
// the alert holds more than one change, so That was me stays on History's
// row, beside every change (review 4).
export function grantChangedWords(al) {
  const segs = grantSegments(grantIdentityWords(al && al.message));
  // A split leads wherever it is in the day's alert (review: one added to
  // an earlier open alert of the day).
  const k = segs.findIndex((x) => /^Your (?:account|identity) split/.test(x));
  const lead = k >= 0 ? segs[k] : segs[segs.length - 1] || "";
  return { ...grantChangedOne(al, lead, segs.length > 1 && k < 0), many: segs.length > 1 };
}
// A split, in the node's words (split_words): each part by its wallets,
// never as yours or a thief's, and which one this computer's key counts
// for, by its place in the list.
export const GRANT_SPLIT_HEAD = "Your identity split.";
const ORDINALS = ["first", "second", "third", "fourth", "fifth"];
// Every "the one of wallets ..." after the list becomes the part's place in
// it ("the first", "the other"), so no wallet is named twice. `lede`: the
// list and the first sentence after it (which this computer's keys count
// for); `extra`: the rest (which have no authorization counting), said
// under it in place of who else it could be (the answer within 40 words).
// validator status says them all (status.rs split_lede).
export function splitWords(m) {
  const x = /^Your (?:account|identity) split on [^:]*: (.*?)\. (.*)$/.exec(m);
  if (!x) return null;
  const parts = x[1].split("one of ").slice(1).map((p) => p.replace(/(?:,| and)\s*$/, "").trim());
  if (parts.length < 2) return null;
  const listed = parts.length === 2 ? `One has ${parts[0]}, the other ${parts[1]}.`
    : `One has ${parts[0]}, ${parts.slice(1, -1).map((p) => `one ${p}`).join(", ")} and one ${parts[parts.length - 1]}.`;
  const ord = (k) => (parts.length === 2 ? ["first", "other"][k] : ORDINALS[k]);
  let rest = x[2];
  for (const [p, k] of parts.map((p, k) => [p, k]).sort((a, b) => b[0].length - a[0].length)) {
    if (ord(k)) rest = rest.split(`the one of ${p}`).join(`the ${ord(k)}`);
  }
  const said = rest.split(". ").map((t, i, all) => (i < all.length - 1 ? `${t}.` : t));
  return { lede: `${listed} ${said[0]}`, extra: said.slice(1).join(" ") || null };
}
// "This is the account of wallets ..." (node in_account): while the node
// watches more than one account, which one; said under the facts in place
// of who else it could be (the answer within 40 words).
function takeAccount(m) {
  const k = Math.max(m.lastIndexOf(" This is the account of "), m.lastIndexOf(" This is the identity of "));
  return k >= 0 ? [m.slice(0, k).trim(), m.slice(k + 1).trim().replace(/^This is the account of /, "This is the identity of ")] : [m, null];
}
function grantChangedOne(al, whole, again) {
  if (/^Your (?:account|identity) split/.test(whole)) {
    const w = splitWords(whole);
    return { h1: GRANT_SPLIT_HEAD, lede: w ? w.lede : null, small: w ? w.extra : null };
  }
  const [m, account] = takeAccount(whole);
  return { ...grantChangedShape(al, m, again), small: account };
}
function grantChangedShape(al, m, again) {
  const i = m.indexOf(". ");
  const rest = i > 0 ? m.slice(i + 2).trim() : "";
  // A wallet left: the node's first sentence without its date, which the
  // row and the eyebrow carry, then what the account is now.
  const left = /^(Wallets? .*?) left your (?:account|identity) on [^.]*\.(?: (.*))?$/.exec(m);
  if (left) return { h1: tr`${left[1]} left your identity.`, lede: left[2] || null };
  // None counts: said of the account, never "your keys don't sign" (the
  // stolen wallet's own account can still list this computer's key, and
  // it signs for that one; review 6).
  if (/^Your (?:account|identity) has no authorization that counts/.test(m)) {
    // The day none counts from, as the node says it (review 7: "ends on"
    // read one day off).
    return { h1: al && al.cycle_day != null ? tr`No authorization counts from ${dayDate(al.cycle_day)}.` : tr("No authorization of your identity counts."), lede: rest || null };
  }
  const back = GRANT_BACK_RX.exec(m);
  if (back) {
    const w = /^which wallet (\S+) signed\.$/.exec((i > 0 ? m.slice(0, i + 1) : m).slice(back[0].length));
    // With other keys than the one before, the node ends with its key
    // sentence ("It adds key ..."): that, rather than which one no longer
    // counts, which the headline says (the answer within 40 words).
    const j = rest.indexOf(". It ");
    const keys = j >= 0 ? rest.slice(j + 2) : null;
    const lede = [w ? `Wallet ${w[1]} signed it.` : null, keys || rest || null].filter(Boolean).join(" ");
    return { h1: GRANT_BACK_HEAD, lede: lede || null };
  }
  if (/^Your (?:account|identity)'s authorization changed/.test(m)) return { h1: again ? GRANT_AGAIN_HEAD : GRANT_CHANGED_HEAD, lede: rest || null };
  return { h1: GRANT_CHANGED_HEAD, lede: null };
}

// "about 13 minutes": an age in words.
export function agoWords(secs) {
  if (secs < 60) return tr("less than a minute");
  if (secs < 5400) return `about ${plural(Math.round(secs / 60), "minute")}`;
  if (secs < 172800) return `about ${plural(Math.round(secs / 3600), "hour")}`;
  return `about ${plural(Math.round(secs / 86400), "day")}`;
}

// Whether any Ethereum server was asked, and whether one answered, from
// each server's last answer (ServerView.state; an older node sends
// `healthy` alone, and then only the round's count says it).
export function serversAsked(d, c) {
  const sv = (d && d.servers) || [];
  const known = sv.some((x) => x.state);
  return {
    asked: (c && c.tried > 0) || (known ? sv.some((x) => x.state && x.state !== "NOT_ASKED") : null),
    answered: sv.some((x) => x.state === "OK"),
  };
}

// Ethereum as this machine checks it, in a holder's words (B43:
// "Following finalized blocks with its own light client" was unclear): where
// it reads from, the newest final block it has checked and how old that
// is, and the jargon behind a "How?". Finding its first block, behind (and
// by how much), or no server answering are said as such.
export function ethState(S) {
  const st = S.status, d = st.data, O = machine(S);
  if (isTest(S)) return { title: tr("Practice history"), state: "done", detail: tr("A recorded test history instead of Ethereum."), right: "done" };
  const title = tr`Ethereum, checked on ${O.this}`;
  // "stakers" and "final blocks" were jargon here.
  // The signatures behind How?, in Help's words.
  // "validators" means this network's own on every
  // other line.
  // "stakers" unknown to two readers, and a second
  // story beside "checks every answer".
  const how = tr`${O.This} checks the signatures on every Ethereum block, so no server can fake one.`;
  const ps = publicServers(S);
  // "the signatures Ethereum's own network puts on its
  // blocks" went over readers' heads; they take it on trust, so say what
  // it gives them.
  // If the servers are Ethereum, what is "Ethereum
  // itself"?
  const reads = d.class === "OWN_NODE" ? "It reads Ethereum from your own Ethereum node and checks every answer, so no server can give it a false one."
    : `It reads Ethereum from ${ps.total ? plural(ps.total, "public server") : "public servers"} and checks every answer, so no server can give it a false one.`;
  // Before the light client starts (DataView.connecting, B118): the
  // servers asked so far, and when it tries again, in the app's words.
  const c = d.connecting;
  const sa = serversAsked(d, c);
  if (d.anchor_number == null && c && !torStuck(st)) {
    const now = S.now ? S.now() : st.now_unix;
    // Its Ethereum calls go through Tor only where Tor is the way out here
    // and the settings send them through it (TorView.ethereum).
    const via = torIsTheWay(st) && st.tor.ethereum !== false ? " through Tor" : "";
    const again = c.next_try_unix != null && c.next_try_unix > now ? ` Trying again in ${elapsedWords((c.next_try_unix - now) * 1000)}.` : null;
    // Why the round ended, in the node's word (DataView.connecting.why),
    // never guessed from the servers' states: a round that
    // asked no server is no silence from the servers (rc.8), and
    // servers that replied with an error answered.
    const why = c.why || (again ? missingField("data.connecting.why") || null : null);
    const words = again
      ? ({
        NOT_ASKED: `It couldn't start asking Ethereum servers.${again}`,
        NO_ANSWER: `No Ethereum server answered${via}.${again}`,
        REFUSED: `Ethereum servers answered${via}, but it couldn't start from their answers yet.${again}`,
        CHECKPOINT: "The starting point this release has for Ethereum no longer works. Update the validator.",
      }[why] || tr`It couldn't start from Ethereum's servers yet.${again}`)
      : tr`Asking Ethereum servers${via}: ${c.tried} of ${c.of} tried, ${elapsedWords(Math.max(0, now - c.since_unix) * 1000)}.`;
    return { title, how: ETH_ASK_HOW, state: "now", working: true, detail: words, lean: words, right: "" };
  }
  const healthy = (d.servers || []).filter((x) => x.healthy).length;
  // Never "no server answers" of servers nobody asked yet.
  if ((d.servers || []).length && !healthy && sa.asked !== false) {
    // Nothing for the holder to do ("Add a server" to a
    // holder who has no server).
    return { title, how, state: "now", detail: torStuck(st) ? `${torBlockedHere(st) ? "Tor is blocked" : torStuckWords(st)}, so it can't reach Ethereum servers.` : tr("No Ethereum server answers right now. It keeps trying others, and you don't need to do anything."), right: "", blocker: torStuck(st) ? null : "ethereum" };
  }
  const n = d.anchor_number, age = blockAge(st, S.now ? S.now() : st.now_unix);
  if (n == null) return { title, how, state: "now", working: true, detail: tr`${reads} It is finding the newest final block.`, lean: "Finding the newest final block.", right: "" };
  // Its checks have failed in a row (DataView.failing):
  // the node's words and for how long, after what it last checked, which
  // it keeps.
  const f = d.failing && d.failing.words ? d.failing : null;
  const failing = f ? ` ${sentence(f.words)} Failing for ${agoWords(Math.max(0, (S.now ? S.now() : st.now_unix) - f.since_unix))}.` : "";
  if (age != null && age > 2400) return { title, how, state: "now", working: !f, failing: !!f, detail: `${reads} It is ${agoWords(age)} behind, at block ${fmt(n)}${f ? "." : ", and catching up."}${failing}`, lean: f ? sentence(f.words) : `${agoWords(age).replace(/^a/, "A")} behind, and catching up.`, right: "behind" };
  // short: the state in a few words for a row of facts (
  // "Checked up to block 26,415,835" meant nothing to readers).
  // "a number that means nothing" (the block's own
  // number is in the CLI and the certificate's receipt).
  // Failing, the step stays done (what it checked holds, and readiness
  // doesn't move back), but never says "Done" beside it (review, final 2).
  return { title, how, state: "done", failing: !!f, detail: `${reads}${age != null ? ` Its newest checked block is ${agoWords(age)} old.` : ""}${failing}`, right: f ? "not up to date" : "done", short: age != null ? tr`Up to date (checked ${agoWords(age)} ago)` : tr("Up to date"), ...(f ? { lean: sentence(f.words) } : {}) };
}

// When the network's next final certificate is: day one's before the
// network has one, else the cycle the node waits for, else today's or
// tomorrow's at 19:30 UTC.
function nextFinal(S, stage, now) {
  const st = S.status, net = netFacts(S);
  const at = (day) => day * DAY + 19 * 3600 + 1800;
  const waits = historyWaitsFor(st);
  if (stage === "BEING_SIGNED" && waits != null) return { at: at(waits), first: false };
  if (net.firstFinal == null && net.day1 != null && now < at(net.day1)) return { at: at(net.day1), first: true };
  return { at: now < at(st.today) ? at(st.today) : at(st.today + 1), first: stage === "FIRST_CERTIFICATE" };
}

// "today at 21:30 your time (19:30 UTC)", "on Sun 1 Nov at ...": an instant
// against now.
function atWords(unix, now) {
  const r = relAt(unix, now);
  return r === "today" || r === "tomorrow" ? `${r} at ${here(unix)}` : `on ${localDate(unix)} at ${here(unix)}`;
}

export function readiness(S) {
  const st = S.status;
  const O = machine(S);
  const d = st.data;
  const now = S.now ? S.now() : st.now_unix;
  const today = st.today;
  const test = isTest(S);
  const stage = historyStage(S);
  const held = historyHeld(st);
  const full = stage === "FULL_CHECK" || (held && d.history === "FULL_CHECK");
  const asking = !held && ASKING_STAGES.includes(stage);
  const p = d.history_progress_permille;
  const node = !!(S.session && S.session.mode === "node");
  const blocked = torStuck(st);
  // Tor connecting, never while this network goes without Tor (LB1).
  const warming = torConnecting(st);
  const steps = [];
  const add = (o) => steps.push({ state: "wait", detail: null, right: "", frac: o.state === "done" ? 1 : 0, ...o });
  // A step's percentage never goes back within a run (rc.8 testers: 92%
  // fell to 90%, and 85% to 0%, when the measure changed from one phase to
  // the next). The node keeps its per mille forward within a join attempt
  // (api.rs forward_only); a lower one, or none, is a new attempt or a new
  // run, which counts afresh. Kept in the page's state (S.kept).
  const kept = S.kept || (S.kept = { p: null, pct: {} });
  if (p == null || (kept.p != null && p < kept.p)) kept.pct = {};
  kept.p = p;
  const forward = (id, v) => {
    if (v == null) return v;
    const r = Math.max(v, kept.pct[id] || 0);
    kept.pct[id] = r;
    return r;
  };

  // 1. Other validators: one to download the history from (two for a node
  // without a history checkpoint, as its note says), and one to send its
  // signature after that. Who runs them isn't counted (D156).
  const peers = historyPeerCount(st);
  const need = peersToAsk(st);
  const connected = !blocked && peers >= need;
  // Only the holder can fix a node alone after Tor is up (B45): the step
  // says so and links to the fix.
  // Bridges are the holder's step only where Tor is blocked here: a loss
  // reconnects by itself, and no internet or a sign-in page is Today's to
  // say.
  const short = !connected && (torBlockedHere(st) || torUse(st) === "PROXY_DOWN" || (!blocked && !warming && peers < need));
  const words = (n) => (n === 2 ? "two" : "one");
  add({
    // Each step named as a task, never in the past tense before it is done
    // ("Downloaded" read as done).
    // Every step its How? (rc.7: "explain more for those who want
    // to know").
    id: "peers", title: tr("Connect to the network"), state: connected ? "done" : "now",
    how: tr`${torIsTheWay(st) ? "Through Tor, it" : "It"} connects to other validators, to download the history and to send its signatures. It finds them by itself.`, more: ["roles", null],
    detail: blocked ? (torBlockedHere(st) ? tr("Tor is blocked on this network. Bridges may help.") : torUse(st) === "PROXY_DOWN" ? `${torStuckWords(st)}. ${PROXY_DOWN_DO}` : `${torStuckWords(st)}.`)
      : !peers ? (warming ? tr("Connecting privately through Tor. It usually takes a few minutes.") : asking ? tr`Looking for other validators. It needs ${words(need)} to download the history, and it looks by itself.` : tr("Looking for other validators. It looks by itself."))
        : peers < need ? tr`Connected to ${plural(peers, "validator")}. It needs ${words(need)} to download the history.`
          : tr`Connected to ${plural(peers, "validator")}.`,
    // No bare "0 of 1": the words say it.
    // Lean: the action slot says it looks by itself (said twice).
    lean: !blocked && !peers && !warming ? "Looking for other validators." : null,
    right: connected ? "done" : peers && peers < need ? `${peers} of ${need}` : "",
    frac: connected ? 1 : Math.min(1, peers / need) * (blocked ? 0 : 1),
    working: !peers && warming,
    link: short && node ? (blocked ? (torUse(st) === "PROXY_DOWN" ? ["Change the proxy", "/settings#privacy"] : ["Add bridges", "/settings#bridges"]) : ["Add a validator's address", "/settings#add-peer"]) : null,
    blocker: short ? (blocked ? (torUse(st) === "PROXY_DOWN" ? "proxy" : "tor") : peers ? "onepeer" : "nopeers") : null,
  });

  // 2. Ethereum, checked here.
  // While it asks the servers, the How? is the app's own (ETH_ASK_HOW).
  const es = ethState(S);
  add({ id: "eth", ...es, ...(es.state === "now" && !isTest(S) ? { how: ETH_ASK_HOW } : {}), more: ["ethereum", "checked"] });

  // 3. The network's history found: the day it agreed on, from a final
  // certificate. Not needed by a node that checks the history itself.
  const found = held || full || ["DOWNLOADING", "CHECKING", "REBUILDING", "BLOCKS"].includes(stage);
  const nf = nextFinal(S, stage, now);
  const net = netFacts(S);
  const ahead = !found && (stage === "FIRST_CERTIFICATE" || stage === "BEING_SIGNED" || (net.firstFinal == null && net.day1 != null && now < nf.at && nf.first));
  const agreed = S.network && S.network.latest_final_day != null ? S.network.latest_final_day : null;
  add({
    // "History found" over a line saying it comes
    // tomorrow; the title names the step, the right column says when.
    // "The network's history · Done" over "Download the
    // history · 40%" read as a contradiction; the step finds the day.
    // AGREE-01 (rc.8): the history is the agreed day in 6529's signed record
    // (node.rs join); a test build without one takes the newest day two
    // validators agree on.
    id: "found", title: tr("Find the agreed day"), more: ["history", "checkpoint"], how: test ? tr("It asks other validators for the newest day the network agreed on, and takes the history up to that day.") : tr("It downloads the history up to an agreed day that 6529 signed, and works out every day after it itself."), state: found ? "done" : ahead || !connected ? "wait" : "now",
    detail: full ? tr`${O.This} checks the history itself, so it needs none from the network.`
      : test && held ? tr("A recorded test history.")
        : found ? (agreed != null && !held ? tr`The network agreed on ${dayDate(agreed)}.` : tr("The network agreed on it."))
          : ahead ? (nf.first ? tr`It comes once day one's result is final, ${atWords(nf.at, now)}.` : tr`It comes once the newest day's result is final, ${atWords(nf.at, now)}.`)
            : connected ? (test ? tr("Asking other validators for the newest day they agreed on.") : tr("Asking other validators for the agreed day that 6529 signed.")) : tr("It asks once it's connected."),
    right: found ? "done" : ahead ? relAt(nf.at, now) : "",
    working: !found && !ahead && connected,
    // B145: how long it has asked (nothing is counted while it asks).
    fresh: !found && !ahead && connected && stage === "ASKING" ? freshLine(S, "answer") : null,
    // A step ahead with its date says it on the lean card (zones).
    dated: !found && ahead,
  });

  // 4. Downloaded, by the node's per mille, never its note's words: the
  // download fills 100 to 800 of it (node.rs JOIN_AGREED_PERMILLE,
  // JOIN_BUNDLE_PERMILLE), never p / 10, which ended the step at 80%.
  const dlPct = forward("download", stage === "DOWNLOADING" ? (p != null ? Math.max(0, Math.min(100, Math.floor((p - 100) / 7))) : null) : null);
  const downloaded = held || full || ["CHECKING", "REBUILDING", "BLOCKS"].includes(stage);
  add({
    id: "download", title: tr("Download the history"), state: downloaded ? "done" : stage === "DOWNLOADING" ? "now" : "wait",
    how: test ? tr("It downloads the agreed history from other validators, and checks it against the network's signatures before it uses it.") : tr("It downloads the history from other validators, and checks it against the record 6529 signed before it uses it."), more: ["history", null],
    // The check is said once, in the card's intro (
    // three times on one screen, never explained). "It
    // downloads it" had two pronouns and no subject.
    detail: full ? tr`${O.This} reads it from Ethereum itself.` : test && held ? tr("A recorded test history.") : downloaded ? tr`${O.This} downloaded the agreed history from other validators.`
      : tr`${O.This} downloads the history from other validators${stage === "DOWNLOADING" && torCarries(st) ? ", through Tor" : ""}.`,
    right: downloaded ? "done" : dlPct != null ? `${dlPct}%` : "",
    pct: dlPct, frac: downloaded ? 1 : dlPct != null ? dlPct / 100 : 0, working: stage === "DOWNLOADING" && dlPct == null,
    // B145: when the last page of the history came.
    fresh: stage === "DOWNLOADING" ? freshLine(S, "page") : null,
  });

  // 5. Rebuilt and matched: the agreed day computed here by both programs,
  // with the network's result. A full check measures its own progress.
  const rebuilding = ["CHECKING", "REBUILDING", "BLOCKS", "FULL_CHECK"].includes(stage);
  // The Ethereum blocks read since the agreed day, as the node counts them,
  // with the time left at the rate it measured (B82: the step sat at 90%
  // for half an hour while it read them).
  // B101: the block headers come first, counted, then the blocks; each
  // fills half the bar (rc.6: 0 blocks for up to 13 minutes, then a first
  // time left of two hours).
  const bk = rebuilding && d.blocks && d.blocks.total > 0 ? d.blocks : null;
  const hd = bk && bk.headers != null ? Math.min(bk.headers, bk.total) : null;
  // The step on one scale through its phases (rc.9): the headers and the
  // blocks fill 0 to 90%, as the node's per mille moves from 850 to 900
  // (node.rs JOIN_BLOCKS_PERMILLE, driver.rs JOIN_REPRODUCING_PERMILLE);
  // rebuilding the day after them is 90%, and nothing is counted before
  // the blocks start (it was 85%, then 0% when their count came).
  const bkPct = bk ? Math.min(90, Math.floor((90 * (hd != null ? hd : bk.total + bk.read)) / (2 * bk.total))) : null;
  // B145: each block counts as it is checked (rc.7: the count moved in
  // steps of 1,000 and sat at 0 for ten minutes), with when the last one
  // was, so a slow pass shows it is alive.
  const fr = bk ? stageFresh(S) : null;
  const last = !fr ? "" : fr.moved ? `, last one ${fr.ago} ago` : `, started ${fr.ago} ago`;
  const bkWords = !bk ? null : hd != null ? `${O.This} has read ${fmt(hd)} of ${fmt(bk.total)} Ethereum block headers since the agreed day${last}.`
    : `${O.This} has checked ${fmt(bk.read)} of ${fmt(bk.total)} Ethereum blocks since the agreed day${last}${bk.eta_secs != null ? `, ${agoWords(bk.eta_secs)} left` : ""}.`;
  const pScale = (x) => (x <= 850 ? null : x >= 900 ? 90 : Math.floor((90 * (x - 850)) / 50));
  const rbPct = forward(full ? "check" : "rebuild", bk ? bkPct : rebuilding && stage !== "CHECKING" && p != null ? (stage === "FULL_CHECK" ? Math.floor(p / 10) : pScale(p)) : null);
  const failed = !held && (st.alerts || []).some((a) => a.code === "HISTORY_MISMATCH" && !a.acknowledged);
  // Between counted passes there is no rate to measure. The service
  // records the start of this stage even when a later count changes.
  const localDay = !held && !bk && stage === "REBUILDING";
  const since = localDay ? d.stage_since_unix : null;
  const started = Number.isSafeInteger(since) && since > 0 && Number.isFinite(now) && now - since >= 1
    ? `Started ${elapsedWords((now - since) * 1000)} ago.` : null;
  add({
    // "signs only once it matches" read as checking
    // nothing; the match gates the first signature only.
    id: "rebuild", title: full ? tr("Check against Ethereum") : tr("Rebuild and match"), more: ["history", "rebuild"], how: full ? null : tr("It computes the agreed day itself from the downloaded history. Its first signature comes once its own result for that day matches the network's."), state: held ? "done" : rebuilding || failed ? "now" : "wait",
    detail: held ? (full ? tr("It checked the whole history, and both of its programs agree.") : test ? tr("Both of its programs agree.") : tr("Both of its programs got the network's result."))
      : failed && !rebuilding ? tr`A history another validator sent didn't give the agreed result here, so ${O.this} didn't use it. It's asking other validators. You don't need to do anything.`
      : bkWords ? bkWords
      : localDay && rbPct === 90 ? tr`${O.This} is rebuilding the day the network agreed on. Progress can stay at 90% during this step.`
      : rebuilding ? `${STAGE_WORDS[stage] || STAGE_WORDS.REBUILDING}.`
        // "so a bug in one shows up" read as a buggy
        // program.
        : tr("It computes the agreed day itself, twice, with two programs written separately. Its first signature comes once both match the network's result."),
    right: held ? "done" : rbPct != null ? `${rbPct}%` : "",
    pct: rbPct, frac: held ? 1 : rbPct != null ? rbPct / 100 : 0, working: rebuilding && rbPct == null, blocks: bkWords,
    // The peak's one line: the same without which blocks, which Today's
    // step says (rc.9: the peak's first screen within its 120 words).
    blocksShort: bkWords ? bkWords.replace(/ since the agreed day/, "") : null,
    // This computer's Now row: the count alone.
    brief: !bk ? null : hd != null ? `${fmt(hd)} of ${fmt(bk.total)} block headers read${last}.` : `${fmt(bk.read)} of ${fmt(bk.total)} blocks checked${last}.`,
    // B145: no count while it rebuilds the day: how long it has run.
    fresh: localDay ? started : rebuilding && !bk ? freshLine(S, "step") : null,
  });

  // 6. Authorization and the day it takes effect.
  const me = st.keys[0];
  const ok = !!me && authorized(S);
  const from = countsFrom(S);
  // The authorization counts as complete once the wallet has signed.
  add({
    id: "auth", title: tr("Authorization"), more: ["keys", "authorize"], how: tr`An authorization usually counts from the next day, which starts at ${here((today + 1) * DAY)}.`, state: ok ? "done" : "now",
    detail: !me ? tr("It needs a key first.") : ok ? (from != null ? tr`Authorized. It counts from ${fromSentence(S, from, O)}${fromSure(S, from) ? "." : ""}` : tr("Authorized by your wallet.")) : tr("You sign one message with your wallet to authorize the key."),
    right: ok ? "done" : "",
    link: !me ? ["Make a key", "/setup/key"] : !ok ? ["Authorize", "/setup/authorize"] : null,
    authorized: ok,
  });

  // 7. Ready: the actual first signing day, only once every step is done
  // (an authorization that counts from a later day is enough: the step
  // says the day).
  const counted = steps.filter((x) => !x.optional);
  const ready = counted.every((x) => x.state === "done" || (x.id === "auth" && x.authorized));
  const day = firstSignDay(S);
  const t = day * DAY + 900;
  const open = now < today * DAY + 19 * 3600;
  add({
    id: "ready", title: tr("Ready"), state: ready ? "done" : "wait",
    how: tr("Once the other steps are done, it signs each day's result by itself."), more: ["day", "signing"],
    // The first signature's date where the steps above set it (the date sat on the authorization's row, a day before it).
    detail: !ready ? firstSignLine(S, O, { it: true, noWhy: true }) : day <= today && open ? tr("It signs today's result.") : tr`It signs ${relAt(t, now) === "today" || relAt(t, now) === "tomorrow" ? relAt(t, now) : `on ${localDate(t)}`} at about ${here(t)}.`,
    right: ready ? (day <= today && open ? "today" : relDay(day, now)) : "",
  });
  // The counter and the bar count by one rule, every step of the
  // eight (B37: "2 of 7" over eight rows, and the bar
  // counted the authorization where the counter didn't).
  const all = steps;
  const isDone = (x) => x.state === "done" || (x.id === "auth" && x.authorized);
  const done = all.filter(isDone).length;
  const fraction = ready ? 1 : all.reduce((a, x) => a + Math.max(0, Math.min(1, isDone(x) ? 1 : x.frac || 0)), 0) / all.length;
  const blocker = all.map((x) => x.blocker).find(Boolean) || null;
  // D156, said once and true of the node (node.rs checked_by_checkpoint):
  // the history matches the release's checkpoint, or the agreed days'
  // certificates lead back to it ("a fingerprint built
  // into this release" three times, never explained).
  // "checkpoint" and "leads back" baffled every reader,
  // and on release night no agreed day is written into the release: the
  // first record reaches the node in 6529's signed release list (node.rs
  // history_checkpoints, D156).
  // "so in the end I trust 6529's signature": anyone can
  // rebuild the checkpoint from Ethereum (protocol checkpoint.rs), which
  // the release or 6529's signed list of releases carries; and the match
  // gates the first signature only.
  const intro = held || full || test ? null : `${O.This} downloads the network's history from other validators. ${CHECKPOINT_WORDS} Then ${O.this} computes that day itself, and every day after it. Its first signature comes once its own result for that day matches the network's. After that it signs its own result each day.`;
  // Under the count, while the steps left need nothing from the holder
  // ("3 of 8 steps done", so which three, and must the
  // laptop stay on until tomorrow?).
  const byItself = !steps.some((x) => x.state !== "done" && (x.blocker || (x.link && !(x.id === "auth" && x.authorized)) || (x.id === "auth" && !x.authorized)));
  // "catches up" beside "if it's off it doesn't sign
  // that day": the steps carry on, a day off is still a day off.
  const alone = byItself && !ready && !test ? `These steps happen by themselves. If ${O.this} is off, it carries on when it's on again.` : null;
  // The same truth for the lean card's How?, in the words Today and the
  // peak use (D156: anyone can rebuild the checkpoint).
  const introShort = intro ? CHECKPOINT_WORDS : null;
  return { steps, ready, done, total: all.length, fraction, signDay: ready ? day : null, blocker, intro, introShort, alone, stage };
}

// The progress view: one bar for the whole, then each step.
export function readyCard(S, o = {}) {
  const R = o.R || readiness(S);
  // o.lean (docs/ui-words.md): a step's sentence only while it is the step
  // in progress, needs the holder or carries a date; the rest behind its
  // How?. The page says "Nothing to do" itself, so the card doesn't.
  const lean = !!o.lean;
  // "Authorized. It counts from Sun 1 Nov." beside a
  // first signature of Mon 2 Nov; the Ready step says the date.
  // o.noReadyDate: the page's lede gives the first signature's day, so the
  // Ready row doesn't say it again (docs/ui-words.md: each thing once).
  const says = (x) => !lean || (x.state === "now" && !!live[x.id]) || x.state === "now" || x.failing || x.dated || x.blocker || (x.link && !(x.id === "auth" && x.authorized)) || (x.id === "auth" && !x.authorized) || (x.id === "ready" && !o.noReadyDate);
  // What the service is doing for a step now, live (rc.7), before
  // the step's own words.
  const live = R.ready ? {} : liveSteps(S);
  const said = (x) => (x.state === "now" && live[x.id] ? live[x.id] : lean && x.lean ? x.lean : lean && x.id === "download" && x.state === "now" ? `From other validators${torCarries(S.status) ? ", through Tor" : ""}.` : x.detail);
  // B145: a step at work says when it last moved, or how long it has run.
  const words = (x) => { const t = said(x); return x.state === "now" && x.fresh && !(x.state === "now" && live[x.id]) ? `${t ? `${t} ` : ""}${x.fresh}` : t; };
  // A step done whose checks now fail (Ethereum's) is drawn open, never
  // a green check beside "Not up to date"; it still counts as done.
  const row = (x) => h("li", { class: `${x.failing ? "now" : x.state}${x.optional ? " opt" : ""}` }, icon(x.failing ? "ring" : x.state === "done" ? "checkc" : x.state === "now" ? "busy" : "ring"),
    // A step's name and its state are the checklist's rows, data a holder
    // scans (docs/ui-words.md); its sentence and How? are words (rc.8: the
    // joining screens over 120 words at 1440).
    h(lean ? "div.leanstep" : "div", lean ? h("span.stitle", { "data-words": "data" }, x.title) : x.title,
      // A How? only on the step that matters now (14 Nov: one How?
      // on every row of a card is noise); the done and waiting steps are
      // their name and state.
      // With no validator yet, the action slot's How? says what to do, so
      // the step's would say it twice (14 Nov).
      lean && x.how && (x.state === "now" || x.failing || x.blocker) && !(x.blocker === "nopeers" && R.blocker === "nopeers") ? howBox(x.how, x.more && x.more[0], x.more && x.more[1]) : null,
      says(x) && (x.detail || x.link) ? h("span.sub", words(x) || "", x.link ? [words(x) ? " " : "", h("a", { href: x.link[1], "data-nav": "" }, x.link[0])] : null) : null,
      !lean && x.how ? howBox(x.how, x.more && x.more[0], x.more && x.more[1]) : null,
      x.state === "now" && x.pct != null ? bar(x.pct, "mt8") : x.state === "now" && x.working ? working("mt8") : null),
    // Sentence case, as the peak's card shows it.
    h("span.r", { "data-words": lean ? "data" : null }, x.right ? x.right.charAt(0).toUpperCase() + x.right.slice(1) : ""));
  return h(`div.card.tight.readycard${lean ? ".lean" : ""}${o.cls || ""}`, { role: "group", "aria-label": tr("Ready to sign") },
    // The card's own How? only when no step has one (14 Nov: one
    // How? a card).
    lean ? h("div.spread", h("span.label", R.ready ? tr("Ready to sign") : tr`${R.done} of ${R.total} steps done`), R.intro && !R.steps.some((x) => x.how && (x.state === "now" || x.failing || x.blocker)) ? howBox(R.introShort, "history", "checkpoint") : null)
      : h("div.spread", h("span.label", R.ready ? tr("Ready to sign") : tr("Getting ready to sign")), h("span.cap.readycount", R.ready ? tr("Ready") : tr`${R.done} of ${R.total} steps done`)),
    // One bar on the card, the step in progress's own measure; the steps
    // are counted in the label (rc.6: a bar for the whole at 75%
    // over the step's at 90% read as a contradiction).
    !lean && R.alone ? h("p.cap.mt8.readyalone", R.alone) : null,
    !lean && R.intro ? h("p.small.dim.mt12", R.intro) : null,
    h("ul.checks.mt16", R.steps.map(row)),
    // B145: after the steps; Today's lean card leaves it to the action slot
    // (closeLine's calm line), above the card.
    R.ready || lean ? null : restartNotice(S),
    R.ready ? null : eventsFold(S));
}

// What the holder needs to do while the validator gets ready, in one line
// (B45: "no idea what this means"): the one step only the holder can
// take, with its link; else that the page can be closed.
// Only a validator with Help new validators
// find the network on has an address to send (peers.js selfBlock: a home
// validator otherwise "only connects out"), so the holder you know is one
// whose validator has it on.
export const ADDRESS_FROM = "A holder you know whose validator has Help new validators find the network on can send you its address.";
export function closeLine(S, R, o = {}) {
  const r = R || readiness(S);
  const step = r.steps.find((x) => x.blocker);
  const O = machine(S);
  // o.lean (docs/ui-words.md): one short sentence in the action slot, the
  // rest behind its How?. o.noAddress: the page after authorizing, which
  // sends the holder to Today for the way to add one.
  if (step && o.lean) {
    const tail = `If none connect within an hour, check Tor in Settings › Privacy. ${ADDRESS_FROM} Add it in Settings › Peers.`;
    const lean = {
      tor: ["Bridges may help.", null],
      proxy: [PROXY_DOWN_DO, null],
      onepeer: ["This test build needs a second validator.", `${ADDRESS_FROM} Add it in Settings › Peers. An address can't change what ${O.this} signs.`],
      nopeers: ["It finds other validators by itself.", tail],
      ethereum: [`${O.This} keeps trying other Ethereum servers.`, null],
    }[step.blocker];
    // Its How? at the end of the sentence (a summary alone on its line
    // read as a fragment, rc.7 direction review).
    if (lean) return h("div.leanclose", h("p.small", lean[0], lean[1] ? [" ", howBox(lean[1], "roles", null, tr("How?"))] : null));
  }
  if (step) {
    // The way to the fix once, inside the sentence ("Add
    // a peer in Settings › Peers. Add a peer").
    // Asking a stranger for an address sounded like how
    // scams start. The node looks by itself; Tor first; a holder you know;
    // and an address can't change what this machine signs.
    const looks = `${O.This} looks for other validators by itself, usually within a few minutes. If it finds none in an hour, check that Tor shows Connected in `;
    const peerTail = o.noAddress ? "." : `. ${ADDRESS_FROM} Add it in Settings › Peers. An address can't change what ${O.this} signs.`;
    const what = {
      tor: ["Tor is blocked on this network. Add bridges in ", "Settings › Privacy", "/settings#privacy", "."],
      proxy: ["The proxy for Tor isn't answering. Open the program that runs it, or stop using it in ", "Settings › Privacy", "/settings#privacy", "."],
      onepeer: [`Waiting for a second validator. ${ADDRESS_FROM} Add it in `, "Settings › Peers", "/settings#add-peer", `. An address can't change what ${O.this} signs.`],
      nopeers: [looks, "Settings › Privacy", "/settings#privacy", peerTail],
      // Nothing to do ("Add a server" to a holder who
      // has none).
      ethereum: [`No Ethereum server answers. ${O.This} keeps trying others, and you don't need to do anything. If you run your own Ethereum node, you can add it in `, "Settings › Ethereum", "/settings#ethereum", "."],
    }[step.blocker];
    if (what) return h("p.cap.closeline", what[0], h("a", { href: what[2], "data-nav": "" }, what[1]), what[3]);
  }
  return h("p.cap.closeline", r.ready ? tr("You don't need to keep this page open. The validator keeps working in the background.")
    : tr("You don't need to keep this page open. The validator keeps working in the background. Open it again any time to see when it's ready to sign."));
}

// Whether a day counts in this key's record: a vote, or a day it could
// have voted (authorized, the network running). A day before the key
// counts, or before the network's first certificate, is not a "no vote"
// (the weights-only day and the day before the grant were
// counted as misses).
export function recordCtx(S) {
  const from = countsFrom(S);
  const net = netFacts(S);
  return { from, first: net.first };
}
export function countable(ctx, day, o) {
  if (!o) return false;
  if (o.outcome === "SIGNED") return true;
  if (NOT_ITS_DAY.includes(o.reason)) return false;
  if (ctx.from != null && day < ctx.from) return false;
  if (ctx.first == null || day < ctx.first) return false;
  return true;
}

// Why a key didn't sign, in words (never the node's own engine text).
// "what window?": the signing time, with its hours
// where the record has them.
export function missWhy(O, reason, rec, S) {
  if (rec && rec.waiting === "WAITING_HISTORY") return "it was still checking the history";
  // Past this release's horizon the day never comes from Ethereum here.
  // No Ethereum server is to blame either (after a restart the day waits
  // on WAITING_SOURCE: the light client takes no update past it).
  if ((reason === "WAITING_FINALITY" || reason === "WAITING_SOURCE") && rec && pastHorizon(S, rec.day)) return "this release no longer reads Ethereum";
  const off = `${O.this} was off or asleep for the whole signing time${rec && rec.window ? `, ${spanHere(rec.window.opens, rec.window.closes)}` : ""}`;
  return {
    OFFLINE: off,
    WINDOW_CLOSED: "the signing time ended without its signature",
    BEHIND: "it was still catching up when signing closed",
    BEFORE_START: "signing closed before it first ran",
    BEFORE_HISTORY: "signing closed before it had the history",
    BEFORE_GRANT: "its authorization counts from a later day",
    PAUSED: "signing was paused",
    UNCHECKED: "it is set to read the history without checking it (a developer setting), so it never signs",
    NOT_GRANTED: "no authorization listed its key that day",
    EXCLUDED: "the identity was excluded that day",
    SIGNER_STATE: "its signing record stopped a second signature for that day",
    DUAL_RUN_MISMATCH: "its two TDH programs disagreed",
    WAITING_HISTORY: "it was still checking the history",
    WAITING_WEIGHTS: "it was still catching up with the days before",
    WAITING_FINALITY: "Ethereum didn't finish the day in time",
    WAITING_SOURCE: "no Ethereum server answered",
    READS_MISSING: "the day's data didn't pass its checks",
    INPUT_INVALID: "the day's data didn't pass its checks",
    UNKNOWN_FORMAT: "the day's data came in a format this release doesn't read",
    CLOCK: `${O.this}'s clock was off`,
  }[reason] || "it wasn't ready to sign";
}

// Today's state, in UI-SPEC §6's order; the first match wins. A test
// network changes nothing here: its banner is drawn on top.
// Today's state: the node's one answer (StatusSnapshot.day,
// node_api::display::day), the same the CLI gives; never chosen here
// (inventory D1, D15). The page keeps the data the screens draw (the
// day's record, its own key, the certificates, the grant) and one thing of
// its own: "Day one is agreed." shows once per browser (validator.netfirst)
// while the node says it is due.
const DAY_STATE = { NO_KEY: "nokey", GRANT_CHANGED: "grantchanged", ENDED: "ended", NOT_AUTHORIZED: "empty", ELSEWHERE: "elsewhere", DATA_STORE: "datastore", OFFLINE: "offline", PORTAL: "portal",
  TOR_BLOCKED: "torblocked", CLOCK: "clock", EXCLUDED: "excluded", PAUSED: "paused", NOT_COUNTED: "notcounted", LAUNCH: "launch", JOINING: "joining",
  SYNCING: "syncing", READY: "ready", AUTHORIZED: "authorized", WAITING: "waiting", ETH_WAIT: "ethwait", SERVERS: "servers", COMPUTING_EARLIER: "computingearlier", COMPUTING: "computing",
  DIFFERS: "differs", SENDING: "sending", SENT: "sent", IN_CERTIFICATE: "window", FINAL: "final", FINAL_WITHOUT: "finalwithout", ERROR: "error",
  NOT_GRANTED: "notgranted", SIGNER_STATE: "signerstate", MISSED: "missed" };
export function derive(S) {
  const st = S.status;
  const today = st.today;
  const rec = recordOf(S, today);
  const own = ownKey(rec);
  const me = st.keys[0] || null;
  const net = netFacts(S);
  const recent = (S.network && S.network.recent) || [];
  const finals = recent.filter((c) => finalNow(S, c));
  if (!finals.length) for (const c of net.days) if (isFinal(c)) finals.push(c);
  const prevRec = [...st.cycles, ...(S.cycles || [])].filter((c) => c.day < today && c.certificate && isFinal(c.certificate)).sort((a, b) => b.day - a.day)[0] || null;
  const g = latestGrant(S);
  const from = countsFrom(S);
  const out = { rec, own, me, prevRec, test: isTest(S), today, finals, net, grant: g, from };
  const day = st.day;
  if (!day) missingField("day");
  let state = (day && DAY_STATE[day.state]) || "waiting";
  if (state === "syncing" && day.day_one_agreed && (S.netfirstSession || !store("validator.netfirst"))) state = "netfirst";
  // Paused after today's signature: today's state is the real one, with a
  // note that signing is paused.
  if (st.signing_paused && day && day.signed && !["nokey", "ended", "empty", "elsewhere", "offline", "portal", "torblocked", "clock", "excluded"].includes(state)) out.paused = true;
  if (day && day.stopping != null) out.stopping = day.stopping;
  // the network signed more than one result, this computer's being the
  // day's (day.rs split): the network's note, never this computer's result
  if (day && day.split) out.split = true;
  out.state = state;
  return out;
}

// The commands that check a day's certificate (Settings › Advanced: using a
// terminal): export on the validator, then the exact command `validator
// cert export` prints, then --full beside the data (a "DIR"
// placeholder, a command that left out --roster and --grants). The folder
// is named only when the CLI would not find it: the node's own word for it
// (StatusSnapshot.cli_data_dir, only for a signed-in page), else the
// session's on a test network.
export function certCommands(S, day) {
  const st = S.status;
  const test = isTest(S);
  // By its date, as validator cert export takes the day and names the
  // files (verify.rs).
  const date = isoDate(day);
  const file = `certificate-${date}.ce`;
  // One separator style, never a mix such as "D:/v/dn\node-4".
  const dirKnown = normPath((st && st.cli_data_dir) || (S.session && S.session.data_dir) || null);
  const dd = dirKnown ? ` --data-dir ${shellWord(dirKnown)}` : test ? " --data-dir DIR" : "";
  return {
    exportCmd: `validator cert export ${date}${dd}`,
    verify: `validator verify cert ${file} --roster roster-${date}.ce --grants grants-${date}.ce${test ? " --network devnet --devnet-genesis devnet.toml" : ""}`,
    full: `validator verify cert ${file} --full${dd}`,
    dirPlaceholder: test && !dirKnown,
  };
}

// "The certificate it signed stays", "the 4 certificates it signed stay"
// ("the 1 certificate this PC signed stay"). who: "it",
// "this PC".
// "for good" was an idiom readers guessed at.
// "Nobody can remove them" read as a trap, and Leave
// said how long they stay; one set of words for Keys, Leave and Today.
// "six years of my record on strangers' computers" and
// "can I delete it?" from all five: what stays, and that it is public.
export function certsStay(n, who) {
  return n === 1 ? `The one day ${who} signed stays in the network's public record.` : `The ${plural(n, "day")} ${who} signed stay in the network's public record.`;
}

// ---------------------------------------------------------------- shared parts
// A demo's made-up days carry a tag; the screenshots for review leave it
// out, as no holder sees it.
export const exampleTag = (S, day) => (S.session && S.session.demo && day > BUNDLED.day && !store("validator.notag") ? h("span.tag.example", tr("Example day")) : null);

export function youline(O, t) {
  return h("p.youline", h("i"), `${O.device} · ${t}`);
}

// A time of protocol day `day`, in this machine's words: "01:15 here", or
// "Sat 19:15 here" where it falls on another date here (
// Chicago: "the first day is Sun 1 Nov, from 19:00 here" was Saturday).
export function hereOn(unix, day) {
  return hereFrom(unix, day * DAY + 43200);
}

// A day's figures in Today's lede: who signed, B58's phrase once,
// and what it means for the day (B58: the
// phrase on nearly every line, and agreed, Strong and the tag
// "Final · Strong" read as three states, so Today says agreed only). On
// day one only the accounts that sign take part (P53 §6.2), so they hold
// all of it: said as such, never "the day before" of a day that had none.
export function agreedLede(S, c, o = {}) {
  const k = c.signing_accounts, w = certWeight(c);
  const strong = c.level === "STRONG";
  const d1 = networkFirstDay(S);
  const dayOne = d1 != null && c.cycle_day === d1;
  const rule = dayOneRule(S, c.cycle_day);
  const name = dayOne ? "day one" : dayDate(c.cycle_day);
  if (strong && k === 1) return fewDecide(1, name);
  const what = k === 1 ? "the day's TDH result" : "the same TDH result";
  const signed = o.sofar ? `${plural(k, "identity", "identities")} ${k === 1 ? "has" : "have"} signed ${what}.` : `${plural(k, "identity", "identities")} signed ${what}.`;
  // "so they hold 100%" was circular.
  if (rule && w >= 0.99995) return tr`${signed} On day one only the identities that sign take part, and ${k === 2 ? "both" : `all ${k}`} signed this result.`;
  const hold = `${k === 1 ? "It holds" : "Together they hold"} ${pct(w)} of ${baseWords(rule)}`;
  if (strong) return tr`${signed} ${hold}, more than the ${"2/3"} a day needs to be agreed.`;
  if (o.sofar) return tr`${signed} ${hold}. A day is agreed once more than ${"2/3"} has signed.`;
  return tr`${signed} ${hold}, less than the ${"2/3"} a day needs to be agreed.`;
}

// Program A = program B = the network (the seal). o.words: the three
// checks in words with no hashes, for Today (
// "a hex table" for a holder, and the result's hash in two lengths side
// by side); the certificate's receipt keeps the hashes.
export function seal(root, o = {}) {
  const net = o.netRoot || root;
  // One name for each program on every screen (the
  // receipt said Program A and Program B, Today "its second program").
  const rows = [[tr("Main program"), "the validator's own", root], [tr("Second program"), "written separately, to check the first", o.bRoot || root], [o.netLabel || tr("Network"), o.netSub || "the certificate", net]];
  const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
  const allSame = same(root, net) && same(root, o.bRoot || root);
  // The evidence in words: each row's own root, and whether it is the same
  // (three colour bars with "=" marks read as a glitch).
  if (o.words) {
    // No network row before anyone else has signed: "same result" would
    // claim what nobody has said yet.
    // Why two programs, said on the card ("programs A
    // and B" appeared from nowhere).
    // The sentence above says the second program is written separately
    // (said twice).
    // "Second program" read as a second install.
    const W3 = [[o.this || "This computer", root], [`Second check on ${(o.this || "This computer").replace(/^This/, "this")}`, o.bRoot || root], o.netRoot ? [o.netLabel || "The network", o.netRoot] : null].filter(Boolean);
    // o.note: a key that doesn't count yet computes all the same ("does it compute before it may sign?").
    // The rows show the checks. Keep any note that explains the result.
    const lede = o.lean ? (o.note ? h("p.small.mb8", o.note) : null)
      : h("p.small.mb8", tr`${o.this || tr("This computer")} computed it twice, with two programs written separately, and ${same(root, o.bRoot || root) ? "both got the same result" : "the two results differ"}.${o.note ? ` ${o.note}` : ""}`);
    return h("div", lede,
      h("ul.seal3", { role: "group", "aria-label": allSame ? tr("This computer, its second program and the network have the same result") : tr("The results differ") },
        W3.map(([a, r], i) => h("li", { class: i > 0 && !same(r, root) ? "differ" : null }, i === 0 || same(r, root) ? icon("checkc", "g ok") : icon("alert", "g bad"), h("span", a), h("span.cap", i === 0 ? tr("computed it") : same(r, root) ? tr("same result") : "differs")))));
  }
  const rowsEl = rows.map(([a, b, r], i) => h("div", { class: `sr${i > 0 && !same(r, root) ? " differ" : ""}` },
    h("span.sk", h("b", a), h("span", b)), h("span.sh", short(r)),
    i === 0 ? h("span.mark.dim", "") : same(r, root) ? h("span.mark.ok", icon("check"), "same") : h("span.mark.bad", icon("alert", "g bad"), "differs")));
  return h("div.seal", { role: "group", "aria-label": allSame ? tr("The main program, the second program and the network have the same result") : tr("The results differ") }, rowsEl);
}

const checkLi = (cls, ic, title, sub, r) => h("li", { class: cls }, icon(ic), h("div", title, sub ? h("span.sub", sub) : null), h("span.r", r || ""));

// ---------------------------------------------------------------- the day's meter (B40, B41)
const total = (v) => (v || []).reduce((a, b) => a + b, 0);
// Takes each of `minus` out of `from` once, by value; null when one isn't
// there (the certificates were weighed on different rosters).
function without(from, minus) {
  const left = [...(from || [])];
  for (const x of minus || []) {
    const i = left.indexOf(x);
    if (i < 0) return null;
    left.splice(i, 1);
  }
  return left;
}

// Why this node knows nothing of the network yet, in words.
export function connectingWhy(S) {
  const st = S.status;
  if (torStuck(st)) return torStuckWords(st);
  if (torConnecting(st)) return tr("Starting Tor");
  if (!st.net || !st.net.peers) return tr("Looking for other validators");
  return null;
}

// What the meter draws for `day`, from what this node holds, in this
// order: the certificates it checked (each account's arc when the node
// holds the roster, else the signed total), what peers report of a day it
// can't check yet (hatched, B41), today's roster before any signature, and
// otherwise why it knows nothing yet. o: {rec, from, noYou, plainYou,
// youWord (yours, not signed, in the state's words), idle (yours, off the
// day's roster), size, phone, labels, t, aria}.
export function dayMeterModel(S, O, day, o = {}) {
  const m = modelOf(S, O, day, o);
  // Yours as any other arc (the shared card: with weights public, a marked
  // arc would name your account).
  if (o.plainYou && m.you) {
    const y = m.you;
    if (m.mode === "accounts" && y.weight > 0) {
      const list = y.side === "lead" ? "signed" : y.side === "other" ? "other" : "unsigned";
      m[list] = [...m[list], y.side ? y.signed : y.weight];
      if (y.side && y.weight > y.signed) m.unsigned = [...m.unsigned, y.weight - y.signed];
    }
    m.you = null;
  }
  // Without the chain's figures, the TDH ring is this computer's own view:
  // the identities it heard from, never the day's total (0.31.1). What
  // peers report says so in its own words.
  if (o.tdh && !m.chain && !m.reported && (m.mode === "accounts" || m.mode === "total") && m.w > 0) m.seen = true;
  // That view while the 6529 chain decides the day, holding no tally of it
  // yet or one of another result: never "Agreed" in its centre or the
  // agreed result's green (0.31.1: a green Agreed beside a
  // headline that the chain hasn't agreed). Its TDH, as this computer sees
  // it (shield.js meterWords m.undecided).
  if (m.seen && (chainPending(S, day) || chainBar(S, day))) Object.assign(m, { level: "WEAK", undecided: true });
  return m;
}
function modelOf(S, O, day, o) {
  const st = S.status;
  const nw = S.network || {};
  const rec = o.rec !== undefined ? o.rec : recordOf(S, day) || (S.details && S.details[day] && S.details[day].record) || null;
  // dayOne: the network's first day, which had no day before (the caption
  // and the arc's words say so).
  const d1 = networkFirstDay(S);
  const base = { day, size: o.size || 500, phone: o.phone, labels: o.labels, t: o.t, aria: o.aria, dayOne: dayOneRule(S, day), tdh: !!o.tdh };
  // Yours: on the day's roster, its share and what it did (o.youWord says
  // it in the state's own words), or in its certificate; else nothing
  // (B91).
  // This machine's key counts from a later day than this one (B91).
  const cf = countsFrom(S);
  const countsLater = cf != null && cf > day;
  // a key that signed though the certificate shown doesn't hold it: the
  // certificate page's own line says the same (keyAgainst)
  let signedWord = null;
  // 0.31.7: with two or more identities here, the one shown, by its name and
  // address (family.js lens): yours on the ring says which identity it is.
  const fam = S.family || null;
  // Yours, as the ring labels it: the identity's name, or "Your identity"
  // with one here; with a typed name, its short address leads the line
  // under it.
  const whose = () => fam ? fam.name : "Your identity";
  const whoseAt = () => (fam && fam.named ? `${short(fam.address)} · ` : "");
  const you = (w, signed, side) => {
    if (o.noYou) return null;
    const y = { label: fam ? fam.name : O.device, weight: w || 0, signed: signed || 0, side, said: !side && !o.youWord ? signedWord : null };
    // Whose share it is, and of what ("0.3% ·
    // signed", 0.3% of what?).
    // "of the TDH counted today" beside "of the TDH
    // that voted the day before" for one total (the share is of the
    // certificate's W, as the lede's is): the fixed phrase in full, the
    // one the ring's centre and the lede use (rc.18: "of that TDH" under
    // the ring had nothing near it to point back to).
    // With TDH (o.tdh, the certificate page), its TDH first.
    // The arc is the identity's, from any of its computers: named so, not
    // by this computer's name (1 Dec: "Mac mini · signed" on a day
    // the Mac didn't sign), with its TDH, never "of the counted TDH".
    if (w > 0) {
      y.label = whose();
      y.whole = true;
      y.sub = `${whoseAt()}${o.tdh ? `${tdhShort(w)} TDH` : `${share(w / (base.w || 1))} of TDH`} · ${side === "lead" ? "signed" : side === "other" ? "signed another result" : o.youWord || signedWord || "not signed yet"}`;
    }
    // in the certificate, its weight not known here (no roster held)
    else if (side) y.sub = o.youWord || (side === "lead" ? "signed" : "signed another result");
    // Not on that day's roster: nothing of yours on its ring (B91:
    // "PC authorized" on a day this PC had no part in read as if it were
    // part of it); the state's words under it where the page gives some
    // (o.idle, the line under the meter), and when it counts is the lede's.
    else if (o.idle) { y.sub = o.idle; y.off = countsLater; }
    else return null;
    return y;
  };
  // 0. The 6529 chain's figures for the day, where it holds a tally of it
  // (0.31.1): the TDH ring (Today's, the certificate's) is the chain's,
  // never this computer's own list's, which holds only the identities it
  // heard from (a tester on 0.31.0: 144.4M TDH from 100 identities beside
  // the chain's 449.47M of about 632.9M). One arc of the TDH that signed,
  // another result's striped, the rest grey; the 2/3 mark is the chain's
  // own figure (dayline.js chainBar). The arc that signed is split by
  // identity: as the node read them from the chain's blocks, else by what
  // this computer saw, each identity whose signature it holds for the
  // chain's result, and the rest of the chain's TDH that signed in one arc
  // (chainSlices). Its list is the chain's roster's (ring.js).
  const cb = o.tdh && o.chain !== false ? chainBar(S, day) : null;
  if (cb) {
    base.w = cb.w;
    base.catching = catchingUp(S);
    base.today = st.today;
    const m = { ...base, mode: "total", lead: cb.lead, second: cb.second, w: cb.w, level: cb.passed ? "STRONG" : "WEAK", final: cb.final, chain: cb, roster: rosterOf(S, day) };
    m.slices = chainSlices(S, day, rec, cb, !o.noYou && !o.plainYou);
    // this computer's keys' signature on the chain, once a block took it;
    // with its slice, the identity's, named and labelled as on the ring of
    // identities, with its TDH
    m.you = o.noYou ? null : cb.side ? { label: O.device, weight: 0, signed: 0, side: cb.side, sub: cb.side === "lead" ? "signed" : "signed another result" } : you(0, 0, null);
    if (m.you && m.slices && m.slices.you > 0) Object.assign(m.you, { label: whose(), whole: true, sub: `${whoseAt()}${tdhShort(m.slices.you)} TDH · signed` });
    // whose view the slices are, in the spoken words (shield.js meterAria)
    m.who = O.this || "this computer";
    return m;
  }
  // 1. The certificates it checked.
  let certs = [rec && rec.certificate, ...((rec && rec.other_roots) || [])].filter(Boolean);
  // a certificate the network's list holds for a day with no record here
  if (!certs.length && o.rec === undefined) certs = (nw.recent || []).filter((x) => x.cycle_day === day && x.verified_here !== false).slice(0, 1);
  // The newest agreed day the node checked (B93): with no record of it,
  // or with each account's weight where the record has only the total
  // (a joiner's agreed day).
  const na = nw.newest_agreed && nw.newest_agreed.cycle_day === day ? nw.newest_agreed : null;
  if (na && o.rec === undefined && (!certs.length || (!(certs[0].signer_weights || []).length && (na.signer_weights || []).length && sameId(certs[0].cycle_root, na.cycle_root)))) certs = [na, ...certs.slice(1)];
  certs.sort((a, b) => b.signed_weight - a.signed_weight);
  base.catching = catchingUp(S);
  base.today = st.today;
  if (certs.length) {
    const lead = certs[0], others = certs.slice(1);
    base.w = lead.w;
    const m = { ...base, level: lead.level, final: isFinal(lead) };
    const ys = lead.own_signed || 0;
    const otherOwn = others.find((x) => x.own_signed > 0);
    const side = ys > 0 ? "lead" : otherOwn ? "other" : null;
    if (!side) signedWord = ownSignedWords(keyAgainst(rec, lead), isFinal(lead)).ring;
    const sig = lead.signer_weights || [], uns = lead.unsigned_weights || [], yw = lead.own_weight || 0;
    const fits = (sig.length || ys) && total(sig) + ys === lead.signed_weight && total(sig) + total(uns) + yw === lead.w;
    const otherSig = others.flatMap((x) => x.signer_weights || []);
    const rest = fits ? without(uns, otherSig) : null;
    const otherFits = others.every((x) => total(x.signer_weights) + (x.own_signed || 0) === x.signed_weight);
    if (fits && rest && otherFits) {
      Object.assign(m, { mode: "accounts", signed: sig, other: otherSig, unsigned: rest });
      m.you = you(yw, side === "other" ? otherOwn.own_signed : ys, side);
      // What the ring's card needs to make each arc an account (ring.js),
      // where the ring draws yours.
      if (!o.noYou) ringOf(S, m, rec, { w: lead.w, lead, others, unsigned: rest, yw, ys: side === "other" ? otherOwn.own_signed : ys, side, roster: rec && rec.certificate ? rec.certificate.roster_root : null, ownSaid: side ? null : signedWord });
    } else {
      Object.assign(m, { mode: "total", lead: lead.signed_weight, second: total(others.map((x) => x.signed_weight)), w: lead.w });
      const ok = ownKey(rec);
      m.you = you(0, 0, ok && ok.in_certificate ? "lead" : null);
    }
    return m;
  }
  // 2. What peers report of a day it can't check.
  const rep = (nw.reported || []).filter((x) => x.cycle_day === day).sort((a, b) => b.signed_weight - a.signed_weight);
  if (rep.length) {
    base.w = rep[0].w;
    const m = { ...base, mode: "total", lead: rep[0].signed_weight, second: total(rep.slice(1).map((x) => x.signed_weight)), w: rep[0].w, level: rep[0].level, final: isFinal(rep[0]), reported: Math.max(1, rep[0].reported_by || 1), accounts: rep[0].signing_accounts };
    m.you = you(0, 0, null);
    return m;
  }
  // 2b. What two peers said of it, from a node that keeps no certificate
  // of what it hears (an older build): the weight they state as one
  // reported arc where they state it (UnheldDay.heard_weight_ppm), else words, no arc.
  const u = unheldOf(S, day);
  if (u && u.heard_accounts != null && u.heard_weight_ppm > 0) {
    const m = { ...base, mode: "total", lead: Math.min(1e6, u.heard_weight_ppm), second: 0, w: 1e6, level: u.heard_strong ? "STRONG" : null, final: !!u.heard_final, reported: 2, accounts: u.heard_accounts };
    m.you = you(0, 0, null);
    return m;
  }
  if (u && u.heard_accounts != null) {
    const m = { ...base, mode: "connecting", w: 0, heard: u, reported: 2, level: u.heard_strong ? "STRONG" : null, final: u.heard_final };
    // The count in the circle, agreed or not ("Agreed ·
    // 1 account signed"); who says so is the caption's.
    m.centre = { top: dayDate(day), big: u.heard_strong ? "Agreed" : plural(u.heard_accounts, "identity", "identities"), tone: "reported", sub: u.heard_strong ? tr`${plural(u.heard_accounts, "identity", "identities")} signed` : "as two validators say" };
    m.you = you(0, 0, null);
    return m;
  }
  // 3. Today's roster, before any signature reaches it.
  const rw = nw.roster_weights || [];
  if (day === nw.cycle_day && nw.w > 0 && rw.length && total(rw) + (nw.own_weight || 0) === nw.w && st.net && st.net.peers) {
    base.w = nw.w;
    const m = { ...base, mode: "accounts", signed: [], other: [], unsigned: rw, level: null, final: false };
    m.you = you(nw.own_weight || 0, 0, null);
    if (!o.noYou) ringOf(S, m, rec, { w: nw.w, lead: null, others: [], unsigned: rw, yw: nw.own_weight || 0, ys: 0, side: null });
    // B145: three hours into the window with not one signature here, this
    // node hasn't fetched the day's (a node that took its history after
    // they went out asks for them only near the close): never "0%" for a
    // day the network may have agreed.
    const t = S.now ? S.now() : st.now_unix;
    m.unfetched = !!(rec && rec.window && rec.window.opens != null && t >= rec.window.opens + 3 * 3600 && t < rec.window.final_at);
    return m;
  }
  // 4. Nothing of the day yet: why.
  const why = connectingWhy(S);
  const m = { ...base, mode: "connecting", w: 0, reason: why };
  const now = S.now ? S.now() : st.now_unix;
  // Connected: a day not started yet says when it starts; else nothing
  // has reached this node of it yet.
  // Never "Nothing reported yet" while validators are connected (B93): a
  // node catching up asks them for the newest agreed day; one with its
  // history waits for the day's first signature.
  if (!why) m.centre = now < day * DAY ? { top: dayDate(day), mid: [tr("Not started")], sub: `starts ${hereOn(day * DAY, day)}` } : { top: dayDate(day), mid: catchingUp(S) ? [tr("Asking for the"), tr("newest day")] : [tr("No signatures"), "yet"], sub: tr`${plural(st.net.peers, "validator")} connected` };
  m.you = you(0, 0, null);
  return m;
}

// The words under the meter on a phone, where the arc's label isn't drawn.
export function meterYou(O, m) {
  const y = m && m.you;
  if (!y) return null;
  // Not on the day's ring (no share, no signature): grey, as the ring
  // draws nothing of it ("not set up yet" in blue).
  // It breaks only between its parts, or after a comma inside one, never
  // elsewhere (rc.15: "TDH · signed" alone on a phone's second
  // line), and in lines of even length (app.css; 10 Nov: "held
  // back" alone at 360 px).
  // Two set lines where it has more than two parts (rc.18: a "·"
  // left at a line's end): whose it is, then what it holds and did; the
  // machine's name in the holder's blue, the rest in the page's ink.
  const parts = `${y.label || O.device} · ${y.sub || ""}`.replace(/ · $/, "").split(" · ");
  const line = (ps, k0) => ps.map((t, i) => [i ? " · " : null, t.split(", ").map((u, j) => [j ? ", " : null, h(k0 + i === 0 ? "span.part.yname" : "span.part", u)])]);
  // the identity's own arc: its name alone, then its TDH and what it did
  const lines = parts.length > 2 ? (y.whole ? [parts.slice(0, 1), parts.slice(1)] : [parts.slice(0, 2), parts.slice(2)]) : [parts];
  return h(`p.youline${y.weight > 0 || y.side ? "" : ".idle"}`, lines.map((ps, n) => h("span.yl", n === 0 ? h("i") : null, line(ps, n === 0 ? 0 : 2))));
}

// What ring.js needs to draw the ring's arcs as accounts, kept on the
// model: the certificates and the meter's own weights, the leading
// result's root, whether signing has closed and what the shares are of.
// Only ringFig uses it; every other ring is drawn from its weights.
function ringOf(S, m, rec, o) {
  const t = S.now ? S.now() : S.status.now_unix;
  // known: the leading result is a FINAL certificate above 2/3, the day's
  // record of who signed; before it, an account not on it is not known
  // here to have missed the day (rc.26).
  m.ringArgs = { ...o, leadRoot: o.lead ? o.lead.cycle_root : null, closed: !!(rec && rec.window && t >= rec.window.closes), known: !!(o.lead && isFinal(o.lead) && o.lead.level === "STRONG"), shareOf: m.dayOne ? `of ${baseWords(true)}` : "of the TDH" };
}

// The day's meter, drawn.
export function dayMeter(S, O, day, o = {}) {
  const mm = dayMeterModel(S, O, day, o);
  return o.A ? ringFig(S, o.A, mm, { key: o.key }) : meter(mm);
}

// The day's meter from a record (the certificate page, the moment, the
// card), with the old call's options where they still mean something.
export function dayShield(S, O, rec, o = {}) {
  const c = o.cert || (rec && mainCert(rec));
  const day = rec ? rec.day : c ? c.cycle_day : S.status.today;
  return dayMeter(S, O, day, { rec: rec || (c ? { day, certificate: c, other_roots: [] } : null), size: o.size, phone: o.phone, labels: o.labels, noYou: o.noYou, t: o.arcT, aria: o.aria, you: o.youSub ? { sub: o.youSub } : undefined });
}

// ---------------------------------------------------------------- glance cards
// The days of this key's record from `from` to `upto`, as quilt tiles: a
// day it couldn't vote on (before it counted, before the network) has no
// tile; today always has one.
// With `pad`, every day keeps its slot: a day before the key could vote is
// an empty "pre" slot (one tile and an empty band).
// id: one key of this computer's, by its keyId (rc.10: a computer that
// holds two keys, each row its own days); else this computer's best.
export function keyDays(S, from, upto, pad, id) {
  const st = S.status;
  const recs = new Map();
  for (const r of [...(S.cycles || []), ...st.cycles]) recs.set(r.day, r);
  const ctx = recordCtx(S);
  const out = [];
  // The quilt starts at the network's day one; the days before
  // it have no slot (empty dashed seats ahead of the first picture
  // read as days missed).
  const d1 = networkFirstDay(S);
  if (d1 != null && from < d1) from = Math.min(d1, upto);
  for (let d = from; d <= upto; d++) {
    const r = recs.get(d);
    const o = id ? ((r && r.keys) || []).find((k) => String(k.key_id || "").toLowerCase() === String(id).toLowerCase()) || null : ownKey(r);
    let s = "none";
    if (o && o.outcome === "SIGNED") s = "signed";
    else if (o && o.outcome === "NOT_SIGNED" && countable(ctx, d, o)) s = o.reason === "DUAL_RUN_MISMATCH" ? "held" : "miss";
    else if (d === upto && r) s = "open";
    if (s === "none" && d !== upto) {
      if (!pad) continue;
      s = "pre";
    }
    const inCert = !!(r && r.certificate && o && o.in_certificate);
    // counted: in the day's certificate, as Today and History's rows say
    // it, and not a day the account's signatures stopped counting (rc.10).
    out.push({ day: d, st: s, root: r && r.cycle_root, today: d === upto, final: inCert && isFinal(r.certificate), counted: inCert && !excluded(S, d) });
  }
  return out;
}
const myDays = (S, upto) => keyDays(S, upto - 6, upto, true);
// The day from which this account's signatures don't count: a key signed
// a second result that day (P53 §13.1), from the KEY_EXCLUDED alert.
export const excludedFrom = (S) => ((S.alerts || (S.status && S.status.alerts) || []).find((a) => a.code === "KEY_EXCLUDED") || {}).cycle_day ?? null;
const excluded = (S, day) => { const vf = excludedFrom(S); return vf != null && day >= vf; };

// "Signed 12 of the last 13 days", from the days this key could sign.
export function record(S) {
  const st = S.status;
  const recs = new Map();
  for (const r of [...(S.cycles || []), ...st.cycles]) recs.set(r.day, r);
  const ctx = recordCtx(S);
  let signed = 0, total = 0, first = null, firstCert = null;
  // The days it could sign and didn't, and every day it could sign
  // (accountRecord).
  const missed = [], counted = [];
  for (const [d, r] of [...recs.entries()].sort((a, b) => a[0] - b[0])) {
    const o = ownKey(r);
    if (!o || !countable(ctx, d, o)) continue;
    const closed = st.now_unix >= r.window.closes;
    if (o.outcome === "SIGNED") { signed++; total++; counted.push(d); if (first === null) first = d; }
    else if (o.outcome === "NOT_SIGNED" || closed) { total++; missed.push(d); counted.push(d); }
    if (o.in_certificate && r.certificate && isFinal(r.certificate) && firstCert === null) firstCert = d;
  }
  // The node's one count (StatusSnapshot.record, kept across restarts,
  // pruning and key replacements) where it gives one; else the days loaded
  // here (Settings said 8 where History said 12).
  const nr = st.record;
  const certs = nr ? nr.certificates : [...recs.values()].filter((r) => ownKey(r) && ownKey(r).in_certificate && r.certificate && isFinal(r.certificate)).length;
  // Days signed whose certificate isn't final yet: the node's list
  // (RecordView.signed_not_final), else the days loaded here.
  const said = nr && Array.isArray(nr.signed_not_final) ? nr.signed_not_final : [];
  const pending = said.length ? [...said] : [...recs.entries()].filter(([d, r]) => { const o = ownKey(r); return o && o.outcome === "SIGNED" && !(r.certificate && isFinal(r.certificate)) && r.window && st.now_unix < r.window.final_at && countable(ctx, d, o); }).map(([d]) => d).sort((a, b) => a - b);
  return { signed, total, first, firstCert: nr && nr.first_day != null ? nr.first_day : firstCert, certs, pending, missed, counted };
}
// The most signed days the node lists for another computer's key
// (node api.rs SIGNED_DAYS_SHOWN): more than the 41 days of records Today
// counts (app.js reads the cycles from 40 days back), as the node's record
// of who signed is (books.rs SIGNERS_DAYS).
const SIGNED_DAYS_HELD = 45;
// The days the identity's record on Today can count: today and the 40
// before it, the records app.js reads.
const CARD_DAYS = 41;
// A key's standings that say it no longer signs for the identity (status.rs
// STANDING_REMOVED, STANDING_ENDED, STANDING_NONE): its line says so. Not
// one counted from a later day, nor one today's roster leaves out; their
// lines, too, end at their last signed day.
const ENDED_STANDINGS = ["REMOVED", "ENDED", "NONE"];
// Whether the node knows a day's signers for another computer's key: a day
// from its days_from to its days_to (rc.26: a computer off until yesterday
// doesn't know those days yet), and, where its list of signed days is full
// (SIGNED_DAYS_HELD), not one before the list's first.
const knowsDay = (k, d) => {
  const list = k.signed_days || [];
  return k.days_from != null && d >= k.days_from && (k.days_to == null || d <= k.days_to) && (list.length < SIGNED_DAYS_HELD || d >= Math.min(...list));
};
// The account's other validators (KeysView.account_keys, B90): a key
// authorized today, or one that signed a day the node knows of (not one
// that counts only from a later day). Each with the days it could sign:
// from its own first day, the first of its unbroken run of authorizations
// (listed_since_day, not counts_from_day, which a later authorization
// moves forward, B90), to today; a key no longer counted today, to its
// last signed day (the view doesn't say the day it was dropped). An
// unsettled listing day may come later than the real one: its line counts
// from its first signed day where that is earlier, and a day before may
// still be one it could sign. days: the days any of them signed;
// known(d): whether the node knows, of each that may have been able to
// sign d, whether it did.
export function otherValidators(S) {
  const today = S.status.today;
  const rows = [];
  for (const k of (S.keys && S.keys.account_keys) || []) {
    const sd = k.signed_days || [];
    if (k.standing !== "AUTHORIZED" && !sd.length) continue;
    const listed = k.listed_since_day ?? k.counts_from_day ?? null;
    const settled = listed != null && k.listed_since_settled !== false;
    const early = Math.min(listed ?? Infinity, ...sd);
    rows.push({ k, signed: new Set(sd), settled, first: settled ? listed : early === Infinity ? -Infinity : early, last: k.standing === "AUTHORIZED" ? today : Math.max(...sd) });
  }
  const days = new Set();
  for (const x of rows) for (const d of x.signed) days.add(d);
  const may = (x, d) => d <= x.last && (d >= x.first || !x.settled);
  return { any: rows.length > 0, rows, days, known: (d) => days.has(d) || rows.every((x) => !may(x, d) || knowsDay(x.k, d)) };
}
// The identity's record (0.31.5: "this shows for this validator only, not
// the full account"): of the days any of its validators could sign, those
// one of them signed; and for each validator, this computer first, what
// it signed of the days it could, from its own first day. The days run
// from the identity's first day, or from the first day a record here
// covers (this computer's own, or the node's record of who signed) where
// that is later, and at most CARD_DAYS. A day is not known here where
// none of them is known to have signed it and the node doesn't know
// whether one that could did; today too, while its signing time is open.
// Null with no other validator, or with fewer than two days of this
// computer's to count, where the card's own first-day words say it.
export function accountRecord(S, R = record(S)) {
  const other = otherValidators(S);
  if (!other.any || R.total < 2) return null;
  const st = S.status;
  const rows = other.rows;
  const own = new Set(R.counted || []);
  const ownMissed = new Set(R.missed || []);
  const ownFirst = own.size ? Math.min(...own) : Infinity;
  const d1 = networkFirstDay(S);
  const from = Math.max(st.today - (CARD_DAYS - 1), d1 ?? -Infinity,
    Math.min(ownFirst, ...rows.map((x) => x.first)),
    Math.min(ownFirst, ...rows.map((x) => x.k.days_from ?? Infinity), ...other.days));
  const r0 = recordOf(S, st.today);
  const open = (d) => d === st.today && !!(r0 && r0.window) && st.now_unix < r0.window.closes;
  const counts = (x, d) => d >= x.first && d <= x.last;
  let signed = 0, total = 0, unknown = 0, first = null;
  for (let d = from; d <= st.today; d++) {
    if (!own.has(d) && !other.days.has(d) && !rows.some((x) => counts(x, d))) continue;
    const s = (own.has(d) && !ownMissed.has(d)) || other.days.has(d) ? "signed" : open(d) || !other.known(d) ? "unknown" : "missed";
    // today, before this computer's record counts it, while whether the
    // others signed isn't known: not one of the days yet
    if (d === st.today && !own.has(d) && s === "unknown") continue;
    total++;
    if (first === null) first = d;
    if (s === "signed") signed++;
    else if (s === "unknown") unknown++;
  }
  if (total < 2) return null;
  const mine = [...own].filter((d) => d >= from);
  // since: the day it started, where that is on the card; else null, and
  // its line says the card's last days. This computer's first record here
  // is its start only where it signed nothing before (firstSigned, the
  // node's word): the records loaded are the last 41 days, or fewer while
  // they load, never a start of their own. until: for a key not counted
  // today, its last signed day, where that is before today; stopped: its
  // standing says it no longer signs for the identity. one: the day, where
  // it has one.
  const began = firstSigned(S);
  const each = [{ name: "This computer", mid: "this computer", signed: mine.filter((d) => !ownMissed.has(d)).length, total: mine.length, unknown: 0,
    since: ownFirst >= from && (began == null || began >= ownFirst) ? ownFirst : null, until: null, stopped: false, one: mine.length === 1 ? mine[0] : null }];
  for (const x of rows) {
    let n = 0, s = 0, u = 0, one = null;
    for (let d = Math.max(from, x.first); d <= Math.min(st.today, x.last); d++) {
      const known = knowsDay(x.k, d);
      // today counts once it signed, or once its signing time is over and
      // its signers are known
      if (d === st.today && !x.signed.has(d) && (open(d) || !known)) continue;
      n++;
      one = d;
      if (x.signed.has(d)) s++;
      else if (!known) u++;
    }
    // by the name the holder gave it, else as another validator with its
    // key's short code as Keys shows it, never a bare key code beside this
    // computer's own key: "your other validator" where it is the one,
    // "another of your validators" among several
    const label = keyNameOf(S, x.k.pubkey);
    const [who, mid] = rows.length > 1 ? ["Another of your validators", "another of your validators"] : ["Your other validator", "your other validator"];
    const code = `key ${keyCode(x.k.pubkey)}`;
    if (n) each.push({ name: label || `${who} (${code})`, mid: label || `${mid} (${code})`, signed: s, total: n, unknown: u,
      // an unsettled listing day isn't its start for sure
      since: x.settled && x.first >= from ? x.first : null, until: x.last < st.today ? x.last : null,
      stopped: x.last < st.today && ENDED_STANDINGS.includes(x.k.standing), one: n === 1 ? one : null });
  }
  return { first, signed, total, unknown, missed: total - signed - unknown, each };
}
// The identity's record in words: its own line, then one for each of its
// validators. Days not known here are said where they are.
export function accountWords(A) {
  const head = tr`Your identity signed ${A.signed || "none"} of ${plural(A.total, "day")}${A.unknown ? `, ${A.unknown} not known here` : ""}`;
  return { head, lines: A.each.map((v) => validatorWords(v, A.first)) };
}
// Each validator's days (0.31.5: "what does it mean 'days it could'"):
// since it started, with the date, unless that is the card's first day,
// which the card's "Since" line already says; the card's last days where
// it started before them or its start isn't certain; one day by its date;
// for one not counted today, to its last signed day; and for one that
// stopped, that it no longer signs.
export function validatorWords(v, first) {
  const n = v.total;
  const start = v.since == null ? null : v.since === first ? "" : dayDate(v.since);
  const to = v.until != null ? dayDate(v.until) : null;
  // the days, all of them, and whether they end in a date set off by a comma
  let days, all, comma = false;
  if (n === 1 && v.one != null && (start == null || to != null)) days = dayDate(v.one);
  else if (to != null) { days = start ? `the ${n} days from ${start} to ${to}` : `the ${n} days to ${to}`; all = start ? `all ${n} days from ${start} to ${to}` : `all ${n} days to ${to}`; }
  else if (start == null) { days = `the last ${n} days`; all = `all of the last ${n} days`; }
  else if (start === "") { days = n === 1 ? "the day it started" : `the ${n} days since it started`; all = `all ${n} days since it started`; }
  else if (n === 1) { days = `the day it started, ${start}`; comma = true; }
  else { days = `the ${n} days since it started on ${start}`; all = `all ${n} days since it started on ${start}`; }
  const end = v.stopped ? " It no longer signs for your identity." : "";
  if (v.unknown === n) return tr`Whether ${v.mid} signed ${days}${comma ? "," : ""} isn't known here.${end}`;
  if (n === 1) return `${v.name} ${v.signed ? "signed" : "didn't sign"} ${days}.${end}`;
  if (v.signed === n) return tr`${v.name} signed ${all}.${end}`;
  return `${v.name} signed ${v.signed || "none"} of ${days}${v.unknown ? `, ${v.unknown} not known here` : ""}.${end}`;
}
// The certificates with this machine's signature in one count with the
// days signed (Today and Keys said "3 days signed" while
// Settings and Leave said "2 certificates", the same morning). o.dd: the
// value of History's row, "2 final so far, and today's at 20:30"; else
// the phrase for a line, "2 certificates, and today's at 20:30". Null with
// neither.
export function certsWords(S, R = record(S), o = {}) {
  const p = R.pending || [];
  if (!p.length) return o.dd ? String(R.certs) : R.certs ? plural(R.certs, "certificate") : null;
  const last = p[p.length - 1];
  const at = hereOn(last * DAY + 19 * 3600 + 1800, last);
  const next = p.length === 1 ? `${last === S.status.today ? "today's" : `${dayDate(last)}'s`} at ${at}` : `${p.length} more by ${at}`;
  if (o.dd) return R.certs ? tr`${R.certs} final so far, and ${next}` : tr`None final yet; ${next}`;
  return R.certs ? `${plural(R.certs, "certificate")}, and ${next}` : p.length === 1 ? tr`first certificate final at ${at}` : tr`first certificates final by ${at}`;
}
// The network's first day is in this machine's record: the node's word
// (RecordView.network_first_day), else its first signature on day one.
export function signedDayOne(S) {
  const nr = S.status && S.status.record;
  if (nr && nr.network_first_day) return true;
  const first = firstSigned(S);
  return first != null && first === networkFirstDay(S);
}
// The first day any key of this machine signed: the node's own answer
// (KeyView.first_signed_day, kept across pruning), else the records here.
export function firstSigned(S) {
  const days = ((S.status && S.status.keys) || []).map((k) => k.first_signed_day).filter((x) => x != null);
  if (days.length) return Math.min(...days);
  return record(S).first;
}

// The record in words, or null before there is one: the days signed of
// the days it could sign, from its first signature ("12
// days signed" from Mon 2 Nov, where a reader counted 13 days; the date
// goes on the line under it). first: the node's first signed day
// (KeyView.first_signed_day), so a record that holds fewer days than the
// key has signed names the same day as the key's own line ("Signing since Sat 14 Nov" over "signing since Mon 2 Nov").
export function recordWords(R, first) {
  if (!R.total) return null;
  const f = first != null ? first : R.first;
  if (R.total === 1) return R.signed ? (f != null ? tr`Signing since ${dayDate(f)}` : tr("Signed its first day")) : tr("Didn't sign its first day");
  return tr`${R.signed} of ${plural(R.total, "day")} signed`;
}

// When this machine signs next, for the glance card: the next day, on a
// day whose own signature is done or past, while it signs normally.
function nextSignWords(S, d) {
  const st = S.status;
  if (!d || !["sent", "window", "final", "finalwithout", "missed", "differs", "error"].includes(d.state)) return null;
  if (st.signing_paused || !st.keys.length || !authorized(S) || d.stopping != null) return null;
  const next = st.today + 1;
  const at = next * DAY + 900;
  return tr`Next signature: ${dayDate(next)}, about ${hereOn(at, next)}`;
}

export function glance(S, O, d, o = {}) {
  const st = S.status;
  const rec = o.rec || d.rec;
  const me = st.keys[0];
  const R = record(S);
  // The key on this card is the one that signs: after a replacement the
  // new key's own day, never the old key's first signature
  // ("b99009ef signing since Mon 2 Nov" for a key that had not signed).
  const mine = me && me.first_signed_day != null ? me.first_signed_day : me && me.last_signed_day != null ? firstSigned(S) : null;
  const meFrom = countsFrom(S);
  const nowG = S.now ? S.now() : st.now_unix;
  const keyWords = mine != null ? `signing since ${dayDate(mine)}` : meFrom != null && meFrom > st.today ? `signs from ${dayDate(meFrom)}` : firstSigned(S) != null && st.keys.length < 2 ? `signing since ${dayDate(firstSigned(S))}` : null;
  // The last 7 days only once there is a day to show: before the first
  // signature the row was one hollow circle that read as a broken image; then the day it starts.
  // A day this computer missed that another of the account's validators
  // signed has a mark of its own; only a day the whole account missed
  // stays empty (21 Nov).
  // A day whose signers among them aren't known here is the quiet "not
  // known here yet", never a miss of the account.
  const others = otherValidators(S);
  const week = myDays(S, o.quiltEnd || st.today).map((x) => {
    if (!others.any || (x.st !== "miss" && x.st !== "held")) return x;
    if (others.days.has(x.day)) return { ...x, st: "covered", held: x.st === "held" };
    return others.known(x.day) ? x : { ...x, st: "unknown", label: tr("not signed here; whether another of your validators did isn't known") };
  });
  const anyDay = week.some((x) => ["signed", "miss", "held", "covered"].includes(x.st));
  // The first signature's day (firstSignDay: never before the history),
  // so the card names the day the lede does.
  const startsOn = meFrom != null ? Math.max(firstSignDay(S), nowG < st.today * DAY + 19 * 3600 ? st.today : st.today + 1) : null;
  // The totals since the first signature; the missed days stay on the
  // markers and the calendar ("Last 7 days" sat under
  // totals that count more than 7 days, and a count of misses read as a
  // fault).
  // With other validators on the account, the big line is the identity's
  // and from its first day, and a line under it says what each of its
  // validators signed (0.31.5).
  const A = o.recordText ? null : accountRecord(S, R);
  const sinceDay = A ? A.first : R.first != null && R.total > 1 ? R.first : null;
  const since = sinceDay != null ? `Since ${dayDate(sinceDay)}` : null;
  // The start date once on the card ("Since Mon 2 Nov" over
  // "signing since Mon 2 Nov").
  // Before the first signature the card's big line says when ("First
  // signature tomorrow"), so the key's line doesn't say it again
  // (14 Nov: the date said twice on this card).
  const firstSoon = !!o.recordText && /^First signature/.test(o.recordText);
  // Nor where this computer's line on the identity's card says its start.
  const ownSince = A && A.each[0].since != null ? A.each[0].since : null;
  const keyLine = since && !o.recordText && (keyWords === `signing since ${dayDate(sinceDay)}` || (ownSince != null && keyWords === `signing since ${dayDate(ownSince)}`)) ? null : firstSoon && /^signs from /.test(keyWords || "") ? null : keyWords;
  // The record links to the days it counts ("which day
  // was missed?"), and the card says when the next signature is
  // (half the card was empty).
  const acct = A ? accountWords(A) : null;
  const recordLine = o.recordText || (acct ? acct.head : recordWords(R, firstSigned(S)));
  const next = nextSignWords(S, d);
  // 0.31.7: with two or more accounts here, the one shown, by its name
  // (family.js lens).
  const c1 = h("div.card", h("span.label", S.family ? `${S.family.name} on ${O.this}` : tr("Your validator")),
    ...((t) => { const [a, b] = String(t).split(" · "); return [h("div.big", !o.recordText && recordLine ? h("a", { href: "/history", "data-nav": "" }, a) : a), o.recordText ? (b ? h("p.cap", b) : null) : since ? h("p.cap", since) : b ? h("p.cap", b) : null, acct ? acct.lines.map((l) => h("p.cap.acctline", l)) : null]; })(recordLine || "Not signing yet"),
    // Before the first day, the day it starts, unless the key's line says
    // it (14 Nov: the date was said twice on this card).
    // With other validators, the strip is this computer's days, their
    // marks on the days it missed (0.31.5).
    anyDay ? h("div.qlab", h("span.cap", others.any ? tr("This computer's last 7 days") : tr("Last 7 days")), quilt(week)) : startsOn != null && !R.total && !firstSoon && keyLine !== `signs from ${dayDate(startsOn)}` ? h("p.cap", tr`Your days show here from ${dayDate(startsOn)}.`) : null,
    // The key named (an unlabelled "9f3a2c71").
    me ? h("p.kline", h("span.cap", tr("Key")), keycode(me.key.pubkey), keyLine ? h("span", keyLine) : null) : null,
    next ? h("p.cap.nextsig", next) : null,
    R.total || anyDay ? h("a.more", { href: "/history", "data-nav": "" }, h("span", S.family ? tr("Its days") : tr("Your days")), icon("arrow", "")) : null);
  const root = rec && rec.cycle_root;
  const most = mainCert(rec);
  let c2;
  if (o.noRoot || !root) {
    // Said in the tense of the moment (
    // "Ethereum closes the day at 01:00 here" at 01:07).
    const opens = rec ? rec.window.opens : null;
    const closed = opens != null && nowG >= opens;
    c2 = h("div.card", h("span.label", tr("Today's result")), h("div.big", o.rootBig || tr("Not computed yet")),
      o.rootHow || null,
      o.rootP === false ? null : h("p", o.rootP || (opens == null ? tr("Computed from Ethereum's last block before midnight UTC, once that block is final.") : closed ? tr`${O.This} computes it from Ethereum's last block before ${here(opens)}, once that block is final.` : tr`It is computed from Ethereum's last block before ${here(opens)}.`)));
  } else {
    const bSame = rec.dual_run && rec.dual_run.outcome === "AGREED";
    // The three checks in words, one hash on the card; the hashes stay on the certificate's receipt.
    c2 = h("div.card", h("span.label", o.rootLabel || tr("Today's result")),
      // What the name and picture are, where they first appear (explained only at the bottom of Help).
      // readers took "Late Quilt" for a card or an NFT: why a
      // number needs a name. The sentence on the card was a fix
      // for a confusion, so it is the name's How?, and the code is the
      // certificate's (readers called "0xb172…c24b" gibberish).
      h("div.row", rosetteSvg(root, 52), h("div", h("div.big", rootName(root)),
        howBox(tr("A name made from the result's code, so results are easy to tell apart. It isn't a card, and its words mean nothing."), "certificate", "final", tr("Why a name")))),
      o.seal === false || !bSame ? null : seal(root, { words: true, lean: true, this: O.This, netRoot: most ? most.cycle_root : null, note: o.sealNote }),
      o.rootP || !bSame ? h("p", o.rootP || `${O.This}'s second program, written separately to check the first, hasn't finished yet.`) : null,
      o.seal === false ? null : howBox(tr`Two programs, written separately, compute each day on ${O.this}. If they disagree, it doesn't sign.`, "day", "twice", tr("Why two programs")),
      o.certLink === false ? null : h("a.more", { href: `/certificate/${rec.day}`, "data-nav": "" }, h("span", o.certLink || tr("See the certificate")), icon("arrow", "")));
  }
  return h(o.mac === false ? "section.glance.two" : "section.glance", { "aria-label": tr("At a glance") }, c1, c2, o.mac === false ? null : macCard(S, O, o));
}

// The newest TDH this computer knows (rc.6: "why saturdays figure
// and not mondays"): the newest day the network agreed on, with that day's
// total and accounts, as this node checked it against the history
// checkpoint (NetworkView.newest_agreed_header); until it has reached
// another validator, the figure built into this release, with its day.
export function tdhFigure(S) {
  const hd = S && S.network && S.network.newest_agreed_header;
  if (hd && hd.cycle_day > BUNDLED.day && hd.total_tdh != null && hd.identity_count != null) return { day: hd.cycle_day, tdh: hd.total_tdh, accounts: hd.identity_count, agreed: true };
  return { ...BUNDLED, agreed: false };
}
// What the validator checks, before it has the history: the newest total
// in one sentence, where it comes from behind How? (lean).
export function checkingCard(S, O) {
  if (isTest(S)) return h("div.card", h("span.label", tr("What you'll be checking")), h("div.big", tr("Practice TDH")), h("p", tr("A recorded test history. Nothing on it counts.")));
  // The day named on the label (this total on release
  // night and the ready page's own a day later read as a mistake). The
  // title and line, word for word (rc.6).
  const f = tdhFigure(S);
  // The download's size: about 120 MB downloaded (node history.rs,
  // ARCHITECTURE.md §15); 130 MB is the store on disk (hardware.md).
  const how = (first) => howBox(`${first}Once ${O.this} has downloaded every card transfer and consolidation since 2021, about 120 MB, it computes the total itself each day.`, "history", "what");
  // One TDH, the burn addresses included, and no second figure anywhere
  // (the network D168). A total from before signed TDH
  // started, the one this release carries or a day agreed before the
  // switch, left them out, so the card shows no total until a day from
  // then on is agreed (countsBurns).
  if (!countsBurns(S, f.day)) {
    return h("div.card", h("span.label", tr("What you'll be checking")), h("div.big", tr("6529 Network's TDH")),
      h("p", tr("Every identity's TDH, worked out from Ethereum. Your validator will verify it."), how("")));
  }
  // The How? at the end of the sentence, never alone on a line (14
  // Nov).
  return h("div.card", h("span.label", `6529 Network's TDH for ${dayDate(f.day)}`), h("div.big", tr`${fmt(f.tdh)} TDH`),
    h("p", tr`TDH is spread across ${fmt(f.accounts)} identities. Your validator will verify it.`,
      how(f.agreed ? "The network's validators agreed on this total. " : "It comes with this version of the validator. ")));
}

// Today's card for this machine: how it connects, then its lines.
export function macCard(S, O, o = {}) {
  const st = S.status;
  const mac = o.mac || machineLines(S, { card: true });
  // The card's headline says how it connects ("This server ·
  // Checking" said nothing).
  // The holder's "Connect without Tor on this network" (B119) first: Tor
  // is on in Settings, and not used on this network.
  const tu = torUse(st);
  const how = tu === "OFF_HERE" ? tr("Connected without Tor on this network") : tu === "RELAYS" ? tr("Connected through your relays") : torStuck(st) ? tr("Not connected")
    : tu === "READY" && st.mode !== "rack" ? tr("Connected privately through Tor") : tu === "CONNECTING" ? tr("Connecting through Tor") : st.mode === "rack" ? tr("Connected directly") : tr("Not private");
  return h("div.card", h("span.label", O.This), h("div.big", o.macBig || how),
    h("ul.list.tight", mac.map(([k, ic, t, href]) => h("li", icon(ic, "g " + k), href ? h("a", { href, "data-nav": "" }, t) : h("span", t)))),
    // One link at the card's foot (14 Nov: two links stacked, each
    // alone on its line); what Tor hides is Settings › Privacy's How?. The
    // way to add an address is the steps card's (said once).
    h("a.more", { href: st.tor.enabled ? "/settings#privacy" : "/settings", "data-nav": "" }, h("span", st.tor.enabled ? tr("Privacy settings") : tr("Settings")), icon("arrow", "")));
}

// The public Ethereum servers this node reads from, counted one way on
// every page (Welcome said 7, Today 9, Settings 4): one
// per server and role in the node's list, its own node left out.
export function publicServers(S) {
  // The node's list (SetupView settings.server_list, what Settings lists),
  // else the servers its status names.
  const list = (S.setup && S.setup.settings && S.setup.settings.server_list) || null;
  const all = (list && list.length ? list : ((S.status && S.status.data && S.status.data.servers) || [])).filter((x) => !String(x.role || "").startsWith("own-"));
  const n = (role) => all.filter((x) => x.role === role).length;
  const data = n("execution"), final = n("beacon"), older = n("archive");
  return { data, final, older, total: data + final + older, own: ((S.status && S.status.data && S.status.data.servers) || []).some((x) => String(x.role || "").startsWith("own-")) };
}

// This machine's lines: Tor, Ethereum, peers, and the release only once its
// deadline is near (a daily countdown otherwise).
// o.card: under the card's own headline, which already says it is
// connected through Tor (the headline and the first line
// said it twice).
export function machineLines(S, o = {}) {
  const st = S.status;
  const healthy = st.data.servers.filter((x) => x.healthy).length;
  const ps = publicServers(S);
  // A test network reads a recorded history, whichever way this node got
  // it (two nodes of one devnet said different things).
  const replay = isTest(S);
  // Tor's line says only what Tor covers here ("servers don't
  // see where it is" with Ethereum servers reached directly).
  const tu = torUse(st);
  const torLine = tu === "OFF_HERE" ? ["bad", "onion", "Without Tor on this network, as you chose. Peers and Ethereum servers see this network's IP address"]
    : tu === "RELAYS" ? ["bad", "onion", "Tor didn't connect in time, so peers connect through your relays. They see this network's IP address"]
    : torStuck(st) ? ["bad", "onion", torBlockedHere(st) ? "Tor: blocked on this network" : torStuckWords(st)]
    : tu === "CONNECTING" ? ["calm", "onion", "Connecting through Tor"]
    : tu === "READY" && st.mode === "rack" ? ["calm", "onion", "Other validators can also reach it through Tor. It connects to them directly, so they see this server's address"]
    : tu === "READY" ? (st.tor.ethereum || replay ? ["ok", "onion", o.card ? null : "Connected through Tor, so other validators and servers don't see where it is"]
      : ["ok", "onion", "Other validators connect through Tor. Ethereum servers see this computer's address"])
    : torOff(st);
  // rc.13: through a proxy program, said once beside the Tor line (not
  // while the proxy isn't answering: the Tor line says that).
  const pxLine = st.tor.proxy && torIsTheWay(st) && tu !== "PROXY_DOWN" ? ["calm", "onion", proxyLine(st.tor)] : null;
  const dl = deadline(S);
  // The release line says what the release check knows: urgent, unsafe or
  // newer first, then the deadline.
  const u = updateView(S);
  const ver = runningVersion(S);
  // The horizon is said only by the node's own alert (rc.25).
  const relLine = urgentUpdate(S) ? ["bad", "down", u.unsafe_reason ? `Validator ${ver}, listed as unsafe` : `Validator ${ver}. ${u.latest} is an urgent update`, "/update"]
    // Said on Today's card, not only as a dot; Today
    // says it at the top too.
    // The updater's own sentence: Windows' restart to finish going back
    // (a step), or going back and checking the release before.
    : autoRestart(S) && backRestart(u.auto.waiting_for) ? ["you", "down", `Validator ${ver} · ${u.auto.waiting_for.replace(/\.$/, "")}`, "/update"]
    : autoBusyElse(S) && u.newer ? ["calm", "down", `Validator ${ver} · ${u.auto.waiting_for.replace(/\.$/, "")}`, "/update"]
    : updateAvailable(S) ? [(autoNextStep(S) || autoWentBack(S)) && !autoRestart(S) ? "calm" : "you", "down", autoRestart(S) ? `Validator ${ver} · Restart Windows to finish installing ${restartFor(u.auto.waiting_for) || u.latest}` : `Validator ${ver} · ${u.latest} is available`, "/update"]
      : dl.show ? [dl.rose ? "bad" : "calm", "down", `Validator ${ver}. Install the next release ${dl.passed ? "now" : `before ${dayDate(dueDay(S))}`}`]
        : ["calm", "down", `Validator ${ver}`];
  // Lean on Today's card (docs/ui-words.md): the card's headline says
  // Tor, What Tor hides says what it hides, and the version is in the
  // footer unless it needs the holder.
  if (o.card) {
    return [
      torLine[2] ? torLine : null,
      pxLine,
      replay ? ["calm", "eth", tr("Reads a recorded test history")]
        : healthy ? ["ok", "eth", tr`Checks every answer from ${ps.own ? "your own node and " : ""}${plural(ps.total, "Ethereum server")}`] : ["calm", "eth", torStuck(st) ? tr("Can't reach Ethereum servers") : tr("Waiting for an Ethereum server")],
      st.net.peers ? ["ok", "globe", tr`Connected to ${plural(st.net.peers, "other validator")}`] : ["calm", "globe", tr("No other validators found yet")],
      relLine[0] === "calm" && relLine.length < 4 && !dl.show ? null : relLine,
    ].filter(Boolean);
  }
  return [
    torLine,
    pxLine,
    replay ? ["calm", "eth", tr("Reads a recorded test history instead of Ethereum")]
      : healthy ? ["ok", "eth", tr`Reads Ethereum from ${ps.own ? "your own node and " : ""}${plural(ps.total, "public server")} and checks every answer itself`] : ["calm", "eth", torStuck(st) ? `${torBlockedHere(st) ? "Tor is blocked" : torStuckWords(st)}, so it can't reach Ethereum servers` : tr("Waiting for an Ethereum server to answer")],
    st.net.peers ? ["ok", "globe", tr`Connected to ${plural(st.net.peers, "other validator")}`] : ["calm", "globe", tr("No other validators found yet")],
    relLine,
  ].filter(Boolean);
}

// NO_PEERS's onions-only case (T12), said the same way on History, the
// Network page and Today: Tor works, but none of the validators this
// computer knows can be reached through it (the cause ONIONS_ONLY). Only
// while Tor is READY and not lost: the cause can outlast a restart (the
// redial plan keeps it until an onion answers), and a Tor that has stopped
// carrying traffic is the Tor part's to explain, never "working".
export const onionsOnly = (S) => {
  const st = S && S.status;
  const tor = st && st.tor;
  if (!tor || tor.state !== "READY" || tor.lost_since_unix != null) return false;
  return !!(st.net && st.net.alone && st.net.alone.cause === "ONIONS_ONLY");
};
// This spell's Tor restarts (status.tor.onion_trouble; none whose last
// came before the spell began), and the next while it is still ahead.
export function torRestarts(S) {
  const st = (S && S.status) || {};
  const ot = (st.tor && st.tor.onion_trouble) || null;
  const alone = st.net && st.net.alone;
  const now = S && S.now ? S.now() : st.now_unix;
  const before = ot && ot.last_restart_unix != null && alone && ot.last_restart_unix < alone.since_unix;
  const next = ot && ot.next_offer_unix != null && !(now != null && ot.next_offer_unix <= now) ? ot.next_offer_unix : null;
  return { ot, n: (ot && !before && ot.restarts) || 0, next };
}
// The onions-only sentence and this spell's restart line. The next restart
// is the earliest, never "at" (a restart also waits for Tor to fail again),
// said only while it is still ahead. Times by the page's one rule: UTC said
// once, on the last time named. A restart is said to be coming only where
// the node restarts Tor itself (restarts_tor): not where an onion service's
// watcher does.
export function onionWords(S) {
  const { ot, n, next } = torRestarts(S);
  const base = "Tor is working, but none of the validators this computer knows can be reached through it.";
  if (!n) {
    if (!(ot && ot.restarts_tor)) return tr`${base} It keeps trying.`;
    return next != null ? tr`${base} It won't restart its Tor connection before ${here(next)}, and keeps trying.` : tr`${base} It restarts its Tor connection in a few minutes and keeps trying.`;
  }
  const at = ot.last_restart_unix;
  if (at == null) return tr`${base} It restarted its Tor connection${next != null ? ` and won't restart it again before ${here(next)}` : ""}.`;
  if (next == null) return tr`${base} It restarted its Tor connection at ${here(at)}, and keeps trying.`;
  const atWords = localTimeShown() && new Date(at * 1000).getTimezoneOffset() !== new Date(next * 1000).getTimezoneOffset() ? here(at) : hhmm(at);
  return tr`${base} It restarted its Tor connection at ${atWords} and won't restart it again before ${here(next)}.`;
}

// At 0 peers: what to do, and where. The node needs one
// other validator to send its signature and fetch the history.
// The node's NO_PEERS alert (driver.rs AL3): alone for ten minutes.
export const noPeersLong = (S) => ((S.status && S.status.alerts) || []).some((a) => a.code === "NO_PEERS" && !a.acknowledged);

// o.row: the state's checklist already links Add a peer (launch, joining),
// so before the alert nothing more is added.
export function peersHint(S, O, o = {}) {
  const st = S.status;
  if (st && st.net.peers === 1 && joinBlocker(S) === "onepeer" && S.session && S.session.mode === "node") {
    return h("div.card.tight.dashed.mt16.peerhint", h("div.row", icon("globe", "g dim"), h("b", tr("The history needs a second validator"))),
      // Only a build without a history checkpoint asks for two (D156): a
      // test network's, or one built from source without the release's.
      h("p.small.dim.mt4", tr`This test build has no history checkpoint, so two validators must send the same history. ${ADDRESS_FROM} Add it in Settings › Peers. An address can't change what ${O.this} signs.`),
      h("a.more", { href: "/settings#peers", "data-nav": "" }, h("span", tr("Add a validator's address")), icon("arrow", "")));
  }
  if (!st || st.net.peers > 0 || torStuck(st) || !S.session || S.session.mode !== "node") return null;
  // Tor works, but none of the validators this computer knows answers
  // through it: History's words, and no address to add or Tor to check
  if (onionsOnly(S)) {
    if (!noPeersLong(S) && !o.card) return o.row ? null : h("p.cap.mt12.peerline", icon("globe", "g dim"), ` ${onionWords(S)}`);
    return h("div.card.tight.dashed.mt16.peerhint", h("div.row", icon("globe", "g dim"), h("b", tr("No other validators found yet."))),
      h("p.small.dim.mt4", tr`${O.This} needs at least one to send its signature and to fetch the history. ${onionWords(S)}`));
  }
  // The card only once the node has been alone ten minutes (its NO_PEERS
  // alert): while Tor starts, a line is enough (the card
  // appeared at once, seconds after start). The line and the checklist row
  // both link to Settings › Peers.
  if (!noPeersLong(S) && !o.card) {
    return o.row ? null : h("p.cap.mt12.peerline", icon("globe", "g dim"), ` ${torConnecting(st) ? tr("Tor is still connecting. Other validators show up in a few minutes.") : tr("No other validators connected yet. They usually show up within minutes.")} `,
      h("a.howmore", { href: "/settings#add-peer", "data-nav": "" }, tr("Add a validator's address"), " ", icon("arrow", "gi")));
  }
  // What to do, in the page's words: the address comes from the other
  // holder's Settings › Peers, never a terminal.
  return h("div.card.tight.dashed.mt16.peerhint", h("div.row", icon("globe", "g dim"), h("b", tr("No other validators found yet."))),
    // Asking a stranger for an address sounded like how
    // scams start.
    h("p.small.dim.mt4", tr`${O.This} needs at least one to send its signature and to fetch the history, and it keeps looking by itself. ${torConnecting(st) ? tr("Tor is still connecting, which can take a while on some networks. ") : st.tor.enabled ? tr("Check that Tor shows Connected in Settings › Privacy. ") : ""}${ADDRESS_FROM} Add it in Settings › Peers. An address can't change what ${O.this} signs.`),
    h("a.more", { href: "/settings#add-peer", "data-nav": "" }, h("span", tr("Add a validator's address")), icon("arrow", "")));
}

// ---------------------------------------------------------------- lean Today (docs/ui-words.md)
// The ring's caption in one sentence; what agreed means behind its How?,
// in B58's words.
export function leanCaption(m, O) {
  // Who reports it, then that this machine checks it (
  // the circle says how many accounts signed).
  if (m.reported) return tr`${m.reported === 1 ? "A validator" : m.reported === 2 ? "Two validators" : `${m.reported} validators`} ${O.this} reached report${m.reported === 1 ? "s" : ""} it. ${O.This} checks it once it has the history.`;
  // Nothing heard yet: what it will show, never a circle filling that it
  // can't see (1 Dec).
  if (m.mode === "connecting") return tr`${O.This} shows who signed once it connects.`;
  // What the ring draws, then what crossing the mark means (B91), with the
  // TDH it takes where the ring is in TDH (rc.18).
  return `${drawWords(m, O.This)} ${markWords(m)}`;
}
// Which day the ring shows, while this machine catches up (B91: a joining
// PC's ring showed a two-day-old day and nothing said why): the newest day
// the network agreed on, by its relation to today where the calendars
// agree, and that this machine computes days itself once it has the
// history. Null on any other ring.
export function ringState(S, m, O) {
  const st = S.status;
  if (!m || !m.catching || m.day == null || m.day === st.today || m.mode === "connecting" || m.reported) return null;
  if (newestAgreed(S) !== m.day) return null;
  const now = S.now ? S.now() : st.now_unix;
  const when = m.day === st.today - 1 && localDay(now) === st.today ? tr("Yesterday") : dayDate(m.day);
  return `${when} is the network's newest agreed day. ${O.This} computes days itself once it has the history.`;
}
// The ring's caption as one block under it, on one alignment (rc.6:
// the caption sat centred and "What agreed means" left-aligned at another
// edge): which day it is where that needs saying, what the ring draws and
// what the mark means, then its How? (or link) at the end of the same
// lines. o.cap: the caption's words instead of leanCaption's (null for
// none); o.how: the How? or link (null for none); o.lead: words before
// the caption, as day one's name.
// The links under a ring's caption, in one centred row on the caption's
// alignment (rc.18: the caption sat centred and its links at the
// left edge): the ring's See all (ring.js ringMore) and the place's own
// links, then the opened list under the row.
export function ringFoot(fig, ...links) {
  const row = [fig && fig.ringMore, ...links].filter(Boolean);
  return [row.length ? h("p.ringlinks", row) : null, fig && fig.ringList];
}
export function ringCaption(S, m, O, o = {}) {
  const cap = o.cap !== undefined ? o.cap : m ? leanCaption(m, O) : null;
  const state = m ? ringState(S, m, O) : null;
  if (!cap && !state && !o.lead) return null;
  const how = o.how !== undefined ? o.how : howBox(agreedHow(!!(m && m.dayOne)), "certificate", "strong", tr("What agreed means"));
  return h(`figcaption.figcap.meterline.ringcap${o.cls || ""}`, state ? h("span.rcstate", state) : null,
    h("span.rcdraw", o.lead ? [o.lead, cap ? " " : null] : null, cap || null), how ? [" ", how] : null, o.after || null);
}
// Who "voted": a signature is the account's vote ("I
// never voted"), cast that day or in the 7 days before (P53 §6.2). Day one
// had no day before, so its own rule.
// All five tripped on "voted" on every agreed day, and
// the How? was a knot of days. What voting is first, then who voted and by
// which TDH, then the rule; the fixed phrase stays in the lede.
export function agreedHow(dayOne) {
  return dayOne ? tr`On day one only the identities that sign take part. The day is agreed once more than ${"2/3"} of their TDH has signed one result.`
    // 1 Dec: no "counted TDH"; what counts, in plain words.
    : tr`Agreed means identities holding more than ${"2/3"} of the TDH signed one result. ${TDH_THAT_COUNTS}`;
}
export const AGREED_HOW = agreedHow(false);
// What this machine is doing while it gets ready, in one sentence, and
// what it waits for before it signs (readiness, D156).
export function readyLede(S, O) {
  const stage = historyStage(S);
  // (rc.10: Today's answer within 40 words while it connects)
  const doing = stage === "PEERS" ? `${O.This} looks for validators with the history.`
    : stage === "FIRST_CERTIFICATE" || stage === "BEING_SIGNED" ? `${O.This} downloads the network's history once the newest day is final.`
      : stage === "ASKING" ? `${O.This} is asking validators for the network's history.`
        : stage === "DOWNLOADING" ? `${O.This} is downloading every card transfer since 2021.`
          : stage === "FULL_CHECK" ? `${O.This} is checking the whole history against Ethereum.`
            : `${O.This} is checking the network's history.`;
  // The match gates the first signature only ("signs
  // only once it matches" read as checking nothing afterwards).
  return `${doing} ${stage === "FULL_CHECK" ? "Its first signature comes once the check is done." : "Its first signature comes once its result matches the network's."}`;
}

// ---------------------------------------------------------------- Today
// Once this computer has signed the day, said plainly at the top of Today
// (rc.8 tester: ticks and "Nothing to do." left them unsure it had signed):
// "Signed today at 00:17 UTC", in UTC unless the holder chose this
// computer's time (B134); without the time for a page not signed in (its
// signed_unix is blanked). Not where the headline already says it signed.
export function signedToday(S, d, ld) {
  const own = d && d.own;
  if (!own || own.outcome !== "SIGNED" || !d.rec || d.state === "sending") return null;
  const n = d.rec.day;
  // rc.10: once its signature is in the day's certificate, that it
  // counts for the account, plainly; the time of signing until then.
  // Under the "Today" label, "Signed, counted ..." (its answer within 40
  // words); by the date where the label names another day.
  // 0.31.7: with two or more identities here, "this identity", the one
  // shown (a name reads well only where any name does).
  const whose = S.family ? "this identity" : "your identity";
  if (own.in_certificate && !excluded(S, n)) return ld === n ? `Signed, counted for ${whose}.` : `Signed ${dayDate(n)}, counted for ${whose}.`;
  const when = own.signed_unix ? ` at ${here(own.signed_unix)}` : "";
  return ld === n ? `Signed today${when}` : `Signed ${dayDate(n)}${when}`;
}

// The day card's words on a day the 6529 chain decides, Today's and the
// certificate page's, in one place: a change of wording is one edit here
// and its test. `t` is this computer's name (machine's O.This), `sh` a
// share of the TDH, `min` minutes. "Count" means one thing on the card:
// counting toward the day's result, the chain's tally.
export const DAY_CARD = {
  // the headline, `d` the day's date
  agreedHead: (d) => `${d} is agreed.`,
  notAgreedHead: (d) => `${d} isn't agreed on the 6529 chain yet.`,
  signingHead: (d) => `${d} is being signed.`,
  notAgreedP2pHead: (d) => `${d} wasn't agreed.`,
  // the count of who signed, as this computer sees it: where the chain
  // holds no tally of the day (`of` the identities seen, `k` those that
  // signed, `sofar` before the final count)
  count: (of, k, sofar) => {
    const did = `${sofar ? (k === 1 ? "has signed" : "have signed") : "signed"} it.`;
    if (of === 1) return `The only identity ${SEEN} ${did}`;
    return of ? `Of the ${plural(of, "identity", "identities")} ${SEEN}, ${fmt(k)} ${did}` : `${plural(k, "identity", "identities")} ${did}`;
  },
  // the chain's verdict, where the count of who signed stood
  agreed: "The 6529 chain agreed it.",
  soFar: (sh) => tr`${sh} of the TDH on the 6529 chain has signed it so far. A day is agreed once more than ${"2/3"} has.`,
  // the certificate page, of its own result: another than the chain's,
  // or one the page can't match with the chain's
  agreedOther: "The 6529 chain agreed another result.",
  leadsOther: "Another result leads on the 6529 chain so far.",
  agreedDay: "The 6529 chain agreed the day.",
  notAgreedDay: "The 6529 chain hasn't agreed the day yet.",
  verdictOther: (passed) => (passed ? "The 6529 chain agreed another result" : "Another result leads on the 6529 chain"),
  verdictDay: (passed) => (passed ? "The 6529 chain agreed the day" : "Not agreed on the 6529 chain yet"),
  noOwnHow: (t, seen) => tr`${t} has no result of its own for the day to match with the 6529 chain's. The figures above are this result's, as ${seen} it.`,
  cantMatchHow: (passed, seen) => tr`The page can't tell whether this result is the one the 6529 chain ${passed ? "agreed" : "leads with so far"}. The figures above are this result's, as ${seen} it.`,
  otherHow: (seen) => tr`The figures above are this result's, as ${seen} it.`,
  // the certificate page's verdict box and receipt where the chain holds
  // this result's tally, or none of the day yet
  verdictOnChain: (passed) => (passed ? "Agreed on the 6529 chain" : "Not agreed yet"),
  onChainHow: (passed, sh) => (passed ? tr`More than ${"2/3"} of the TDH on the 6529 chain signed it, so the day is agreed.` : tr`${sh} of the TDH on the 6529 chain has signed it so far, and a day is agreed once more than ${"2/3"} has.`),
  verdictPending: "Not agreed on the 6529 chain yet",
  pendingHow: (seen) => tr`The 6529 chain holds no signatures of the day yet. The figures above are this result's, as ${seen} it.`,
  agreementOnChain: ["Agreed on the 6529 chain.", "More than 2/3 of the TDH on the 6529 chain signed it."],
  agreementSoFar: (sh) => `Not agreed on the 6529 chain yet, ${sh} of its TDH so far.`,
  agreementPending: "Not agreed on the 6529 chain yet. It holds no signatures of the day yet.",
  // while the node catches up with the chain
  catchingUp: (t, d) => `${t} is still catching up with the 6529 chain, so the chain may be further on with ${d} than it shows.`,
  // this computer's part, from the chain's day read
  counted: (t) => `${t} signed it for your identity, and it counted toward the day's result.`,
  countsSoFar: (t) => `${t} signed it for your identity, and it counts toward the result leading on the 6529 chain so far.`,
  onChain: (t) => `${t} signed it for your identity on the 6529 chain.`,
  notInBlock: (t) => tr`${t} signed it for your identity. Its signature isn't on the 6529 chain yet.`,
  notInTime: (t) => `${t} didn't sign it on the 6529 chain in time to count toward the day's result.`,
  differs: (t) => `${t} worked out a different result, so its signature didn't count toward the day's result. That isn't a fault.`,
  differsNoSignature: (t) => `${t} worked out a different result from the one the 6529 chain agreed. That isn't a fault.`,
  differsSoFar: (t) => `${t} worked out a different result from the one leading on the 6529 chain so far. That isn't a fault.`,
  // this computer's part from the network's certificates, where the
  // chain's read says nothing of it: its key in this certificate (and,
  // while the chain still needs it, that it hasn't signed there), its
  // identity's signature from another computer, or another result
  signedHere: (t, notOnChain, yet) => `${t} signed it for your identity.${notOnChain ? ` It hasn't signed on the 6529 chain${yet ? " yet" : ""}.` : ""}`,
  signedElsewhere: (t, open, onChain) => `Your identity signed it from another computer. ${t} ${open ? "hasn't signed it yet" : "didn't sign it"}.${onChain ? " It signed on the 6529 chain." : ""}`,
  signedOther: (t) => `${t} signed a different result. That isn't a fault.`,
  // another result, only where the chain counted one
  otherPassed: (sh) => `Some validators signed a different result on the 6529 chain, ${sh} of the TDH. It doesn't change the day.`,
  otherSoFar: (sh) => `So far some validators have signed a different result on the 6529 chain, ${sh} of the TDH.`,
  // another result as this computer sees it, where the chain holds no
  // tally of the day (`p` its share, `settled` the day agreed), or with
  // no figures, on `when` (today, yesterday, on a date)
  otherSeen: (p, settled) => `Some identities signed a different result, ${p} of the TDH ${SEEN}.${settled ? " It doesn't change the day's result." : ""}`,
  otherSeenWhen: (when) => `Some validators signed a different result ${when}.`,
  // Today's states where the network's certificate tells the day: two
  // results (this computer's another than the network's), and a day it
  // didn't sign (`why` the node's reason, `again` when it signs again)
  twoResultsHead: (d) => `${d} has two results.`,
  twoResultsLede: "That isn't a fault, and your identity still takes part.",
  twoResultsHow: "Both results are public, so the validator's developers can compare them. They look into every day with two results until they find the cause.",
  twoResultsLabel: "Two results",
  missedHead: (t, d) => `${t} didn't sign ${d}.`,
  offline: (span) => `It was off or asleep ${span}. Being offline is never a fault.`,
  windowClosed: (span) => `It missed the signing time, ${span}. Being offline is never a fault.`,
  missedWhy: (why, t, again) => `${why.charAt(0).toUpperCase()}${why.slice(1)}. ${t} signs again ${again}.`,
  missedPill: "Not signed",
  missedLabel: "Missed days",
  notComputedHere: "Not computed here",
  daysResult: "The day's result",
  signedBy: (k) => `${plural(k, "identity", "identities")} signed it.`,
  // the tag once the chain applied the day (as a transaction in a block)
  final: "Final",
  finalSoon: "Final in a few minutes",
  finalLate: (min) => `Final later than the usual ${min} min`,
};

// A day's one time state, on Today's tag and the certificate's record
// (1 Dec: "Agreed" and "Final" beside "So far · final at 19:30" and
// "Signing closes at 19:00" were four time words for one day). Where the
// 6529 chain applied the day, its block's: final once a finalized
// checkpoint holds it, a few minutes before that, as a transaction in a
// block, and past the chain's usual time to final (GET /chain
// final_after_ms) later than usual, as the explorer says it. Where the
// chain decides the day and hasn't applied it, never the certificate's
// own Final: with a tally of it no word at all, and while it holds none,
// none where the certificate's would be Final (`final` stays the
// certificate's, whether its signing time is over, for the headline).
// Else final once the day's certificate is; before the window closes,
// signing until then; between the close and the final count, when it is
// final; past that time with no final count here, that it is due.
export function dayTime(S, day, rec, c) {
  const cd = chainDayOf(S, day);
  if (cd && cd.applied) return cd.final ? { final: true, word: DAY_CARD.final } : { final: false, word: finalWait(S, cd) };
  const tm = certTime(S, rec, c);
  if (cd && cd.tally) return { ...tm, word: null };
  return chainPending(S, day) && tm.final ? { ...tm, word: null } : tm;
}
// While the block that applied the day isn't final: in a few minutes,
// or later than usual once the chain's usual time to final has passed
// since that block.
function finalWait(S, cd) {
  const c = S.chain;
  const at = cd.applied && cd.applied.time;
  // the chain's head, or this computer's clock where no block comes (a
  // halted chain): whichever is later
  const now = Math.max(c && c.head ? c.head.time : 0, (S.now ? S.now() : S.status.now_unix) * 1000);
  const late = !!(c && c.final_after_ms > 0 && at != null && at + c.final_after_ms < now);
  return late ? DAY_CARD.finalLate(Math.round(c.final_after_ms / 60000)) : DAY_CARD.finalSoon;
}
function certTime(S, rec, c) {
  if (c && isFinal(c)) return { final: true, word: tr("Final") };
  const w = rec && rec.window;
  if (!w) return { final: false, word: null };
  const now = S.now ? S.now() : S.status.now_unix;
  return { final: false, word: now < w.closes ? tr`Signing until ${here(w.closes)}` : now < w.final_at ? tr`Final at ${here(w.final_at)}` : tr("Final count due") };
}

// How many identities signed a day's result, of how many could: the one
// count Today and the certificate both give (1 Dec: 54, 50 and 56
// of 63 on two pages). The list is the certificate's own roster, else the
// network's for its current day.
export function signedCount(S, c, o = {}) {
  const k = c.signing_accounts;
  const of0 = c.roster_accounts || (S.network && S.network.cycle_day === c.cycle_day ? S.network.accounts : null);
  const of = of0 && of0 >= k ? of0 : null;
  // The list is the one this computer holds, never the day's whole (a
  // tester on 0.31.0: of 100 where the 6529 chain lists 298), said as the
  // Network page's TDH card says it (0.31.1). Never on a day the 6529
  // chain holds a tally of: the chain's verdict stands there
  // (chainVerdict).
  return DAY_CARD.count(of, k, !!o.sofar);
}

// A day's headline, Today's and the certificate's alike (0.31.1): agreed
// as the 6529 chain says it where it holds the day's tally; while the
// chain decides the day and holds none yet, not agreed, whatever this
// computer's own certificate says; else by that certificate.
export function dayHeadline(S, day, c, tm) {
  const cb = chainBar(S, day);
  const d = dayDate(day);
  if (cb || chainPending(S, day)) return cb && cb.passed ? DAY_CARD.agreedHead(d) : tm.final ? DAY_CARD.notAgreedHead(d) : DAY_CARD.signingHead(d);
  return c && c.level === "STRONG" ? DAY_CARD.agreedHead(d) : tm.final ? DAY_CARD.notAgreedP2pHead(d) : DAY_CARD.signingHead(d);
}
// Whether `c`'s result is the one the 6529 chain's tally leads with, or
// passed: true or false, or null where the page can't tell. The chain's
// root is the day's dayRoot and a certificate's root the network's
// cycleRoot, two hashes of one day that are never equal (0.31.1 compared
// them, and every day the chain held read as another result), so the
// two are never compared. This computer's own dayRoot is compared with
// the tally's (dayline.js ownAgrees), and `c` is this computer's own
// result where its cycle_root is the one this computer computed. Only
// where this computer's own dayRoot is the tally's does that say
// anything of a certificate: its own is the chain's, any other isn't. A
// dayRoot that differs says nothing of one: the dayRoot covers the day's
// change, pair and actor lists too, which the cycleRoot leaves out
// (chain-exec daily.rs daily_cycle_root), so a certificate may hold the
// chain's day in every field it certifies.
export function chainHolds(S, day, rec, c) {
  if (!chainBar(S, day) || !c || !rec || !rec.cycle_root) return null;
  if (ownAgrees(chainDayOf(S, day)) !== true) return null;
  return sameId(rec.cycle_root, c.cycle_root);
}
// The 6529 chain's ring split by identity: from the chain's own list of
// who signed the day's result (chainSigners), else as far as this
// computer saw it (seenSlices). Null where neither has it: the ring keeps
// one arc.
export function chainSlices(S, day, rec, cb, mark = true) {
  return chainSigners(S, day, cb, mark) || seenSlices(S, day, rec, cb, mark);
}
// The identities that signed the day's result on the 6529 chain, as the
// node read them from the chain's blocks (GET /chain/days `signing`): each
// a slice, heaviest first, its TDH as the chain counted it, and `rest` the
// TDH of those past the list's 50, in one arc. Yours (`you`, drawn as yours
// where `mark`) is the identity that holds this computer's keys; on a page
// about one of several identities here (family.js lens), only the one
// holding that identity's keys (`own_keys`), the others here drawn as any
// other identity's, as the lens counts them (family.js splitCert). Taken
// only where the list is of the root the ring shows and its TDH is the
// chain's figure exactly, the listed identities adding up to it unless
// the list is at its 50 (a node that read the day back from the chain
// after a restart may list a key that signed after the day applied, one
// that read it while catching up may miss one); else null. `count` is
// how many it lists.
// The most identities the node lists (node-api chain/days SIGNING_MOST).
const SIGNING_MOST = 50;
function chainSigners(S, day, cb, mark) {
  const d = chainDayOf(S, day);
  const list = d && Array.isArray(d.signing) ? d.signing : [];
  if (!list.length || !d.signing_root || !sameId(d.signing_root, cb.root)) return null;
  const all = Number(d.signing_weight);
  const ws = list.map((x) => Number(x.weight));
  if (!ws.every((x) => x > 0) || !(total(ws) <= all) || all !== cb.lead) return null;
  if (list.length < SIGNING_MOST && total(ws) !== all) return null;
  const ids = S.family ? (S.status.keys || []).map((k) => k.key && k.key.key_id).filter(Boolean) : null;
  const mine = (x) => mark && x.own && (!ids || (x.own_keys || []).some((k) => ids.some((id) => sameId(id, k))));
  const you = total(list.filter(mine).map((x) => Number(x.weight)));
  const seen = list.filter((x) => !mine(x)).map((x) => Number(x.weight)).sort((a, b) => b - a);
  return { you, seen, rest: cb.lead - total(seen) - you, chain: true, count: list.length };
}
// The 6529 chain's ring as far as this computer saw it, for a node that
// gives no list: each slice is an identity whose signature this computer
// holds in its own certificate of the chain's result (chainHolds),
// heaviest first, its TDH as that certificate counts it, and `rest` is the
// rest of the TDH that signed on the chain, in one arc. Yours (`you`,
// drawn as yours where `mark`) only where the chain took this computer's
// attestation for that result. Null where no certificate here is the
// chain's result, or where its signers' TDH is more than the chain's
// figure (the chain may not have taken some of their attestations).
function seenSlices(S, day, rec, cb, mark) {
  const c = rec && [rec.certificate, ...(rec.other_roots || [])].find((x) => x && chainHolds(S, day, rec, x) === true);
  if (!c) return null;
  const ys = cb.side === "lead" ? c.own_signed || 0 : 0;
  const seen = [...(c.signer_weights || []), ...(mark ? [] : [ys])].filter((x) => x > 0).sort((a, b) => b - a);
  const you = mark ? ys : 0;
  const sum = total(seen) + you;
  if (!(sum > 0) || sum > cb.lead) return null;
  return { you, seen, rest: cb.lead - sum };
}
// Whether this computer has no result of its own for the day: no dayRoot
// on the chain's read and no cycle_root in its record.
function noOwnDay(S, day, rec) {
  const cd = chainDayOf(S, day);
  const dayRoot = cd ? cd.own.root : null;
  return !dayRoot && !(rec && rec.cycle_root);
}
// The 6529 chain's verdict on a day it holds a tally of, in one line where
// the count of who signed stood: agreed, else its share so far. Null
// where the chain holds no tally of the day.
export function chainVerdict(S, day) {
  const cb = chainBar(S, day);
  if (!cb) return null;
  return cb.passed ? DAY_CARD.agreed : DAY_CARD.soFar(share(cb.lead / cb.w));
}
// Once the chain applies the day, its tally stops. A certificate has its
// own list and can include later signatures. Only pair the two when the
// node checked this result and its dayRoot matches the chain's.
function todayParticipation(S, m) {
  if (!m.chain || m.day !== S.status.today) return null;
  const d = chainDayOf(S, m.day);
  if (!d || !d.applied) return null;
  const at = d.applied.time / 1000;
  const cutoff = Math.floor(at / DAY) === m.day ? `at ${hhmmUtc(at)} UTC` : "when applied";
  const note = tr("The ring stops when the chain applies the day.");
  const c = checkedParticipation(S, m.day, at);
  if (!c) return { cutoff, caption: h("span.rcstate", note, tr(" Later signatures leave it unchanged.")) };
  const read = `${hhmmUtc(S.status.now_unix)} UTC`;
  const summary = tr`${isFinal(c) ? "Final certificate" : "Certificate"} · ${share(certWeight(c))} of its TDH`;
  const why = tr`This validator's certificate can include later signatures. At ${read}, identities holding ${fmt(c.signed_weight)} of ${fmt(c.w)} TDH on its list signed this result.`;
  return { cutoff, caption: h("div.rcstate", note, " ", h("b", summary), " ", howBox(why, "certificate", "strong")) };
}

function checkedParticipation(S, day, at) {
  const st = S.status;
  const now = S.now ? S.now() : st.now_unix;
  if (S.lost || S.chainDaysStale || S.chainDays.catching_up || Math.floor(now / DAY) !== day ||
      !(st.now_unix >= at && now >= st.now_unix && now - st.now_unix < 60)) return null;
  // Use only the current status. The history and peer reports can be older.
  const rec = (st.cycles || []).find((r) => r.day === day);
  if (!rec) return null;
  return [rec.certificate, ...(rec.other_roots || [])].find((c) =>
    c && c.cycle_day === day && c.verified_here === true && c.cycle_root &&
    Number.isSafeInteger(c.w) && Number.isSafeInteger(c.signed_weight) &&
    c.signed_weight > 0 && c.signed_weight <= c.w && chainHolds(S, day, rec, c) === true);
}

// Whether this computer's attestation counted toward the day's result
// (chain-exec attest.rs: a key's weight adds to the tally only while the
// day isn't applied and the key is in X): true only where the page can
// show it, its block at or before the one that applied the day (or the
// day not applied yet) and every key of this computer's on the round's
// roster active. Else null, the roster not held or not all its keys
// counted, and the card says only that it signed on the chain.
function attestCounted(S, cd) {
  const a = cd.attest;
  if (a.state !== "included" || a.block == null || a.round == null) return null;
  if (cd.applied && !(cd.applied.height >= a.block)) return null;
  const r = rosterOf(S, a.round);
  if (!r) return null;
  const mine = (S.status.keys || []).map((k) => k.key && k.key.key_id).filter(Boolean);
  const on = r.keys.filter((k) => mine.some((id) => sameId(id, k.key_id)));
  return on.length > 0 && on.every((k) => k.active) ? true : null;
}
// Whether the next day applied on this node's chain: then the time to
// attest this day has ended (chain-exec attest.rs, the window).
function nextApplied(S, cd) {
  if (cd.award && cd.award.by_applied_ms != null) return true;
  const v = S.chainDays;
  const next = v && Array.isArray(v.days) ? v.days.find((x) => x.day === cd.day + 1) : null;
  return !!(next && next.applied);
}
// This computer's part, on a day the 6529 chain holds a tally of, from
// the chain's day read: its own dayRoot against the tally's, its keys'
// attestation and the award rule's read. "Count" is counting toward the
// day's result, said only where the read shows it. Null where the read
// says nothing of this computer (no result of its own, nothing signed
// with the time to attest still open), and the certificate's line
// stands.
function chainPart(S, day, O) {
  const cb = chainBar(S, day);
  if (!cb) return null;
  const cd = chainDayOf(S, day);
  const agrees = ownAgrees(cd);
  const at = cd.attest.state;
  if (agrees === false) {
    if (!cb.passed) return { ok: false, line: DAY_CARD.differsSoFar(O.This) };
    return { ok: false, line: at === "included" || at === "signed" ? DAY_CARD.differs(O.This) : DAY_CARD.differsNoSignature(O.This) };
  }
  if (agrees !== true) return null;
  // counted toward the day's result once the day passed; before that,
  // toward this round's tally of the leading result only (tallies are
  // per round), so far
  if (at === "included") return !attestCounted(S, cd) ? { ok: true, line: DAY_CARD.onChain(O.This) } : { ok: true, line: cb.passed ? DAY_CARD.counted(O.This) : DAY_CARD.countsSoFar(O.This) };
  const aw = cd.award;
  // some of its keys' attestations in a block in time (an earlier round's)
  if (aw && aw.keys_recorded > 0) return { ok: true, line: DAY_CARD.onChain(O.This) };
  // sent, in no block yet. The read holds "signed" only while the day is
  // in the attester's window (chain-node read/days.rs, driver attest.rs):
  // once the next day applied it reads none.
  if (at === "signed") return { ok: !cd.applied, line: DAY_CARD.notInBlock(O.This) };
  // the time to attest ended (the next day applied) with no attestation
  // of this computer's in a block: the window refuses it from then on
  // (chain-exec attest.rs), and the award rule's too_late says so
  const late = !!(aw && aw.state === "too_late" && (aw.keys || 0) > 0) || nextApplied(S, cd);
  if (at === "none" && late) return { ok: false, line: DAY_CARD.notInTime(O.This) };
  return null;
}
// The day's second result, in one small line under its own (1 Dec:
// the headline led with it). Where the 6529 chain holds the day's tally,
// only where the chain itself counted another result (its disagreeing
// weight), as its share of the TDH, as the ring draws it; never from
// what the network's certificates say. Without the chain's figures, this
// computer's own certificate's, said as what it sees.
export function splitNote(S, day, rec, c) {
  const cb = chainBar(S, day);
  if (!cb) return otherResultLine(rec, c, { undecided: chainPending(S, day) });
  if (!(cb.second > 0) || !(cb.w > 0)) return null;
  const sh = share(cb.second / cb.w);
  return cb.passed ? DAY_CARD.otherPassed(sh) : DAY_CARD.otherSoFar(sh);
}
// While the node catches up with the chain and holds nothing of the day
// on it yet (0.31.1): the chain may be further on.
export const catchingUpLine = (S, day, O) => (chainCatchingUp(S, day) ? DAY_CARD.catchingUp(O.This, dayDate(day)) : null);

// The holder's part in a day, one line: the identity and this computer
// said apart (1 Dec: "Signed, counted for your account" over "Your
// validator: Computed Waiting" read as a contradiction). The identity's
// part is the certificate's own_signed (its TDH that signed this result,
// from any of its computers); this computer's is its key's place in the
// certificate; and where the 6529 chain agrees days, its signature there
// (the dayline's attest), said only where it differs, while the chain still
// needs it and this computer has caught up with it. ok: the line's mark.
export function yourPart(S, day, rec, c, O, o = {}) {
  // An excluded identity's signatures don't count (History's "Signed, not
  // counted"): the day's own line says so, never "signed it for you".
  if (!rec || !c || excluded(S, day)) return null;
  // Where the 6529 chain holds the day's tally, whether this computer's
  // signature counted is the chain's to say (chainPart), unless `c` is a
  // result the chain's isn't (o.chain false: the certificate page of
  // another result).
  const fromChain = o.chain === false ? null : chainPart(S, day, O);
  if (fromChain) return fromChain;
  const own = ownKey(rec);
  const here = !!(own && own.in_certificate) && ownRoot(rec, c);
  const idIn = (c.own_signed || 0) > 0;
  const open = !dayTime(S, day, rec, c).final && !!rec.window && (S.now ? S.now() : S.status.now_unix) < rec.window.closes;
  // The chain's part only while the chain still needs it
  // (1 Dec): once it holds the day final, this computer's step there is
  // the dayline's to say, if anything.
  const cd0 = chainDayOf(S, day);
  const cd = cd0 && !(cd0.applied && cd0.final) && !cd0.catching_up ? cd0 : null;
  const onChain = cd ? ["included", "signed"].includes(cd.attest.state) : null;
  const chainYet = !!(cd && !cd.applied);
  if (here) return { ok: true, line: DAY_CARD.signedHere(O.This, onChain === false, !!chainYet) };
  if (idIn) return { ok: true, line: DAY_CARD.signedElsewhere(O.This, open, !!onChain) };
  return null;
}

// A second result, in one small line under the day's own (1 Dec: the
// headline led with it). Its share of the TDH, and on an agreed day that
// it doesn't change the result; never a cause the node can't see. Not that
// while the 6529 chain decides the day and holds no tally of it
// (o.undecided, 0.31.1): the day's result isn't known yet.
export function otherResultLine(rec, c, o = {}) {
  if (!rec || !c || !c.w) return null;
  const rest = [rec.certificate, ...(rec.other_roots || [])].filter((x) => x && x !== c && x.cycle_root !== c.cycle_root && x.signed_weight > 0);
  if (!rest.length) return null;
  const w = rest.reduce((a, x) => a + x.signed_weight, 0) / c.w;
  return DAY_CARD.otherSeen(pct(w), c.level === "STRONG" && !o.undecided);
}

// This computer isn't connected, so it can't see the network or the chain
// today: no internet, a sign-in page, Tor blocked or still connecting, or
// no validator reached (1 Dec). A day it already holds final on the
// chain stays as it holds it.
export function unseen(S, d) {
  const st = S.status;
  const cd = chainDayOf(S, st.today);
  if (cd && cd.applied && cd.final) return false;
  return ["offline", "portal", "torblocked"].includes(d.state) || torConnecting(st) || !(st.net && st.net.peers > 0);
}

export function today(S, A) {
  const st = S.status;
  const O = machine(S);
  const d = derive(S);
  const n = st.today, rec = d.rec;
  const c = mainCert(rec);
  const T = { on: "home", status: "ok" };
  // The ring in TDH, as the certificate's: its centre and its 2/3 mark
  // (9 Nov: "this graphic"; 10 Nov).
  const ringOfDay = (day, o = {}) => dayMeterModel(S, O, day, { tdh: true, ...o });
  // mm: the meter's model for the day the figure shows (B40); its caption
  // and the phone's line under it come from the same model.
  let eyebrow, h1, lede, body = null, act = null, fig, cap, banner = null, gl = null, you = null, mm = null;
  // Every state is lean now (docs/ui-words.md: 46 of 74
  // renders broke a budget): the action slot right under the lede, the
  // detail after it, the ring's one-sentence caption. ringHow: what the
  // ring's How? holds when it isn't what agreed means. extra: notes after
  // the action slot (a pause from tomorrow, a replaced key), never in it.
  let ringHow = null;
  const extra = [];
  // part: the holder's part in an agreed or signed day (yourPart), said
  // under the headline's count instead of the signed line over it.
  let part = null;
  // A day's figures once it has a certificate: the headline, the one
  // count, one time state in the tag, the holder's part, and a second
  // result in one small line (1 Dec: "isn't this totally
  // confusing?" of a day with two results).
  const dayHead = (tm, c0) => {
    // Day one's name and the time state in one tag (three
    // tags wrapped at 390).
    const dayOne = n === net.day1;
    const word = [dayOne ? DAY_ONE_TAG : null, tm.word].filter(Boolean).join(" · ");
    eyebrow = [dayLabel, word ? h(`span.tag${tm.final ? ".final" : dayOne ? ".dayone" : ""}`, word) : null, exampleTag(S, n)];
    // Agreed as the ring says it: by the 6529 chain where it holds the
    // day's tally or decides the day, else by the certificate. Under it
    // the chain's verdict where it holds the tally, else the count of who
    // signed; the second result's line is the chain's where the ring is.
    h1 = dayHeadline(S, n, c0, tm);
    lede = chainVerdict(S, n) || signedCount(S, c0, { sofar: !tm.final });
    const two = splitNote(S, n, rec, c0);
    if (two) extra.push(h("p.cap.mt12.switchnote.splitnote", icon("info", "g dim"), h("span", two)));
    const behind = catchingUpLine(S, n, O);
    if (behind) extra.push(h("p.cap.mt12.switchnote.chainbehind", icon("clock", "g dim"), h("span", behind)));
  };
  const net = d.net;
  // Day one gets its own mark on every state of that day (
  // nothing marked the network's first day).
  // The network's first day by that name (rc.8: "Day one" beside
  // Sun 1 Nov read as the holder's own first day).
  const tag = [n === net.day1 ? h("span.tag.dayone", DAY_ONE_TAG) : null, dayTag(S, n)];
  const label = (t) => h("span.label", t);
  const nowU = S.now ? S.now() : st.now_unix;
  // Today is a UTC day. Where this machine's calendar says another date,
  // the eyebrow names it the network's day, in UTC, never "Today" beside a
  // clock on another date ("Today · Thu 22 Oct UTC" at
  // 01:44 on Fri 23 Oct).
  // In this machine's own words, never "UTC" in an eyebrow
  // ("THE NETWORK'S DAY · MON 2 NOV UTC" under "Tue 3 Nov 00:14
  // here"): yesterday's result once the local date has turned.
  const ld = localDay(nowU);
  const dateLabel = label(ld === n ? tr`Today · ${nb(dayDate(n))}` : ld === n + 1 ? tr`Yesterday's result · ${nb(dayDate(n))}` : tr`The network's day · ${nb(dayDate(n))}`);
  // The same without the date, over a headline that names it (lean).
  const dayLabel = label(ld === n ? tr("Today") : ld === n + 1 ? tr("Yesterday's result") : tr("The network's day"));
  // "today" in the ledes only while it is today here.
  const dayWord = ld === n ? "today" : ld === n + 1 ? "yesterday" : `on ${dayDate(n)}`;
  // The network's day one: the release's (mainnet) or the genesis's (a
  // test network); without either, the day this key counts from.
  const from = d.from;
  const firstDay = net.day1 != null ? net.day1 : net.first != null ? net.first : from != null ? from : n + 1;
  const g = d.grant;
  const finalAt = (day) => day * DAY + 19 * 3600 + 1800;
  const signAt = (day) => day * DAY + 900;
  const sig = firstSignDay(S);
  // Until its first signature, how close this machine is to signing
  // (2026-11-01), never a guessed date.
  const R = readiness(S);
  // An urgent update or an unsafe release: its step and buttons in the
  // action slot, never "Nothing to do." under the red strip (blocker).
  // Final copy pass: never while anything else the top bar counts needs
  // the holder either, a newer release to install before the update date
  // or an alert that needs them (History holds its step).
  // rc.5: nor while signing is paused; then Resume (holderStep).
  const step = holderStep(S);
  const urgent = step === "urgent";
  let calledOut = false;
  let resumeShown = false;
  // A primary button of the state's own (DATA_STORE's Show the log): a
  // paused computer's Resume beside it is the ghost, one primary only.
  let ownPrimary = false;
  const calm = (next) => {
    // Today's slot has the step: the strip over it says only what and why.
    if (step === "urgent") { T.updateInSlot = true; return updateAct(S); }
    if (step === "mixed") return mixedAct(S, O);
    if (step === "due") return dueAct(S);
    if (step === "auto") return autoAct(S);
    if (step === "alert") { calledOut = true; return h("div.btns", btn(tr("See what needs you"), { href: "/history", cls: "btn-primary", arrow: true })); }
    // Paused after today's signature: the card under the slot says so.
    if (step === "paused") { resumeShown = true; return d.paused ? h("div.btns", resumeButton(A)) : resumeAct(S, A, O); }
    return nothingToDo(next);
  };
  // While this machine gets ready: the steps card, and the one step only
  // the holder can take, else nothing to do ("catches
  // up" beside "if it's off it doesn't sign that day").
  // B145: after a restart, the restart in its place, so it's seen first.
  const offNext = restartWords(S) || "If it's off, it carries on when it's on again.";
  const readyAct = () => (R.blocker ? closeLine(S, R, { lean: true }) : calm(offNext));
  const readyGl = () => h("section.glance.two", { "aria-label": tr("At a glance") }, checkingCard(S, O), macCard(S, O, { mac: [] }));
  // A sleeping computer and the next signature ("must I
  // keep it awake overnight?"), in the action slot's one sentence.
  const asleep = (until) => (O.rack ? null : `If it's asleep then, it signs when it wakes, before ${until}.`);
  const again = relDay(n + 1, nowU) === "tomorrow" ? "tomorrow" : `on ${dayDate(n + 1)}`;
  const ghostCert = (words, day) => h("div.btns.mt16", btn(words, { href: `/certificate/${day}`, arrow: true, cls: "btn-ghost" }));
  switch (d.state) {
    case "empty": {
      T.status = "setup";
      eyebrow = [label(tr("Setup · 2 of 3 done")), tag];
      h1 = tr("Authorize your key to start signing.");
      lede = tr`${O.This} has made its key. A wallet in your identity must authorize it before it signs.`;
      const night = !net.any;
      act = h("div.btns", btn(tr("Authorize with your wallet"), { href: "/setup/authorize", icon: "wallet" }), h("a.btn.btn-quiet", { href: helpHref("keys", "authorize"), "data-nav": "" }, tr("Why it needs your wallet")));
      body = h("ul.checks.card.tight.mt20.mb24",
        checkLi("done", "checkc", "Key made", d.me ? keycode(d.me.key.pubkey) : null, "done"),
        checkLi("now", "wallet", "Authorize it with your wallet", "You sign one message. It costs no gas.", "next"),
        checkLi("wait", "ring", "First signature", night ? "After the network's first agreed day" : "The day after your wallet authorizes it", ""));
      mm = ringOfDay(night ? firstDay : n, { idle: "after you authorize" });
      break;
    }
    case "launch": {
      const signing = n >= firstDay;
      const own = st.data.history !== "NONE";
      const founder = from == null || from <= firstDay;
      // One word per state ("Getting ready" over "Waiting
      // for the network's first day." with every row done): a founder with
      // the history and a peer is Ready, then All good once day one runs;
      // a node that still needs the history is Waiting, then Getting ready.
      const set = own && st.net.peers > 0;
      T.status = signing ? (set && founder ? "ok" : "busy") : set ? "ready" : "busy";
      // Day one's own times: signing closes at 19:00 UTC, final at 19:30.
      const closed = signing && nowU >= firstDay * DAY + 19 * 3600;
      const isFinalNow = signing && nowU >= finalAt(firstDay);
      // What this node holds or hears of day one: checked, or as other
      // validators report it (B41: "being signed" for a day already agreed).
      const partial = net.days.find((x) => x.cycle_day === firstDay) || null;
      mm = ringOfDay(firstDay, founder ? { idle: "authorized" } : {});
      const agreed = mm.level === "STRONG";
      // A joiner holds no certificate of day one, but two validators tell it
      // how many accounts signed (NetworkView.unheld).
      const heard = partial ? null : unheldOf(S, firstDay);
      const hr = heardRing(heard);
      const hn = hr ? hr.accounts : null;
      // The eyebrow is day one's tag on day one, else none: the headline
      // names the day (docs/ui-words.md).
      eyebrow = [tag];
      // After 20:30 a node without the history says what it does itself
      // (lean: day one is the ring's); before, day one's state
      // (five protocol hours of "being signed").
      h1 = isFinalNow ? (own ? tr("Day one is final.") : tr("Getting ready to sign.")) : agreed ? tr("Day one is agreed.") : closed ? tr("Day one is signed.") : signing ? tr("Day one is being signed.") : tr("Waiting for the network's first day.");
      // The first signature of a node without the history waits for it to
      // check out, never a promised minute (promised 01:15,
      // signed at 03:30): its earliest day, as Keys and This Mac say it
      // ("Authorized. It counts from Sun 1 Nov." beside
      // a first signature of Mon 2 Nov).
      // Why that day is the How? under the lede (B100; lede 20 words).
      const signs = own && founder && sig <= firstDay ? `${O.This} signs day one at about ${hereOn(signAt(sig), sig)}.` : firstSignLine(S, O, { noWhy: true });
      lede = isFinalNow ? (own ? tr`The network's first certificate is final. ${O.This} shows it once other validators send it.` : readyLede(S, O))
        : signing ? (own ? `${founder ? tr("You're one of the first validators. ") : ""}${signs}` : firstSignLine(S, O, { noWhy: true }))
          : tr`Day one starts ${atWords(firstDay * DAY, nowU)}. ${signs}`;
      body = readyCard(S, { R, cls: ".mb24", lean: true, noReadyDate: !isFinalNow });
      act = [isFinalNow ? null : firstSignWhy(S), R.ready ? calm() : readyAct()];
      // Day one's figures as two validators report them: what few accounts
      // mean is the ring's How? (FEW_HOW).
      if (hn && hn < 6 && heard.heard_strong) ringHow = FEW_HOW;
      gl = readyGl();
      break;
    }
    case "joining": {
      // The network has signed for days and this node holds neither a
      // certificate nor the history: say what it waits for, and what helps
      // (a node at one peer said "Ready to go" for 4 days).
      T.status = "busy";
      // A node that checked the history itself waits only for validators.
      const own = st.data.history !== "NONE";
      const b = own ? (st.net.peers ? null : "nopeers") : joinBlocker(S);
      eyebrow = [label(tr("Joining the network")), tag];
      h1 = b === "nopeers" ? tr("Looking for other validators.") : b === "onepeer" ? tr("Waiting for a second validator.") : own ? tr("Catching up with the network.") : tr("Getting ready to sign.");
      lede = own ? tr`${O.This} holds the history itself, and signs once it is connected to other validators.`
        : b === "nopeers" ? tr`${O.This} needs one other validator to download the network's history.`
          : b === "onepeer" ? tr`This test build needs two validators to send the same history. ${O.This} has one so far.`
            : readyLede(S, O);
      body = readyCard(S, { R, cls: ".mb24", lean: true });
      act = readyAct();
      // The newest day the network agreed on that this node checked (B93),
      // else the newest it holds or hears of, else today.
      const seen = net.days[0] || ((S.network && S.network.reported) || [])[0] || null;
      const agreedDay = newestAgreed(S);
      mm = ringOfDay(agreedDay != null ? agreedDay : seen ? seen.cycle_day : n);
      gl = readyGl();
      break;
    }
    case "authorized": {
      // Authorized; the key counts from a later day. No destructive action.
      // One statement until the first signature, in the headline, the pill
      // and This computer's role (B133, testers: "Getting ready" in the pill
      // beside "You're set."; "it showed me as a validator before and now
      // has changed"; "it seems to show both that it's working on today and
      // that my first validation is tomorrow"): "Authorized. It starts
      // signing tomorrow, Fri 6 Nov.", the pill "Authorized", the role
      // "Watcher until Fri 6 Nov" (pages.js thisMachine). What it still
      // does is the steps card's, under it. The date is the first
      // signature's, on the calendar the page shows (B134).
      T.status = "authorized";
      T.pillWord = null;
      const day1 = Math.max(sig, n + 1);
      const at = signAt(day1);
      const rw = relAt(at, nowU);
      const starts = rw === "today" || rw === "tomorrow" ? `${rw}, ${localDate(at)}` : `on ${localDate(at)}`;
      const fromShown = from != null ? from : day1;
      // The day in the headline, never a second day in the eyebrow
      // ("counts from" beside "first signature"; B133:
      // today's date there read as a second story).
      eyebrow = [tag];
      h1 = tr`Authorized. It starts signing ${starts}.`;
      // While it catches up, the newest day the network agreed on (B91).
      mm = ringOfDay(ringDay(S, n));
      if (R.ready) {
        // The time, and why that day behind its How? (B92, B100).
        lede = tr`Its first signature is at about ${here(at)}.`;
        // If it is off then, behind its How?, as on the peak (UI-04: 49
        // words in the answer, against 40).
        const sleepy = asleep(hereFrom(day1 * DAY + 19 * 3600, at));
        // Its two folds on one line after it (14 Nov).
        act = [calm(), h("div.howrow", firstSignWhy(S), sleepy ? howBox(sleepy, "day", "signing", O.rack ? tr("If it's off then") : tr("If it's asleep then")) : null)];
        // It computes today all the same ("does it
        // compute before it may sign?").
        // The network's day, which this machine checks without signing
        // (B133, testers: "it seems to show both that it's working on today
        // and that my first validation is tomorrow").
        const countsWhen = relDay(fromShown, nowU) === "tomorrow" ? "tomorrow" : dayDate(fromShown);
        gl = glance(S, O, d, { mac: false, recordText: `First signature ${rw}`, rootLabel: "The network's result today", sealNote: fromShown > n ? `${O.This} checks it without signing. It signs from ${countsWhen}.` : null });
      } else {
        // When it signs, why that day behind its How? (B92, B100); what
        // it is doing is the steps card's, which the lede points to.
        const line = firstSignLine(S, O, { noWhy: true });
        lede = /once it has the history/.test(line) ? line : tr`Its first signature is at about ${here(at)}, once the steps below are done.`;
        // The lede gives the day, so the Ready row doesn't (rc.8: the
        // joining screens over 120 words at 1440).
        body = readyCard(S, { R, cls: ".mb24", lean: true, noReadyDate: true });
        act = [firstSignWhy(S), readyAct()];
        gl = readyGl();
      }
      break;
    }
    case "netfirst": {
      const f = d.finals[0];
      T.status = "busy";
      T.day = f.cycle_day;
      eyebrow = [label(tr("The network's first certificate")), dayTag(S, f.cycle_day)];
      h1 = tr("Day one is agreed.");
      lede = tr`${plural(f.signing_accounts, "identity", "identities")} signed the network's first day, ${dayDate(f.cycle_day)}. ${O.This} is getting that history to check it.`;
      act = h("div.btns", btn(tr("See its progress"), { on: () => { store("validator.netfirst", "1"); S.netfirstSession = false; A.rerender(); }, arrow: true }));
      mm = ringOfDay(f.cycle_day, { rec: { day: f.cycle_day, certificate: f, other_roots: [] } });
      break;
    }
    case "syncing": {
      const f = d.finals[0] || null;
      // Downloading (no history yet), or rebuilding the agreed day from it.
      const rebuilding = st.data.history !== "NONE";
      T.status = "busy";
      const blk = rebuilding ? null : joinBlocker(S);
      // The same headline as joining on day one, and the card's sentences
      // only where a step is under way.
      eyebrow = [tag];
      h1 = blk === "onepeer" ? tr("Waiting for a second validator.") : blk === "nopeers" ? tr("Looking for other validators.") : tr("Getting ready to sign.");
      // A key authorized from a later day: when it signs and why that day
      // (B92); what it is doing is the steps card's.
      lede = blk === "onepeer" ? tr`This test build needs two validators to send the same history. ${O.This} has one so far.`
        : blk === "nopeers" ? tr`${O.This} needs one other validator to download the network's history.` : from != null && from > n ? firstSignLine(S, O, { noWhy: true }) : readyLede(S, O);
      body = readyCard(S, { R, cls: ".mb24", lean: true, noReadyDate: !blk && from != null && from > n });
      act = [!blk && from != null && from > n ? firstSignWhy(S) : null, readyAct()];
      gl = readyGl();
      // The newest day the network agreed on that it checked (B91, B93).
      const shown = ringDay(S, f ? f.cycle_day : n);
      mm = f && f.cycle_day === shown ? ringOfDay(f.cycle_day, { rec: recordOf(S, f.cycle_day) || { day: f.cycle_day, certificate: f, other_roots: [] } }) : ringOfDay(shown);
      break;
    }
    case "ready": {
      T.status = "ready";
      const hd = rec.header;
      const acct = st.account;
      eyebrow = [dayLabel, tag];
      // The time in the lede, so the headline is two words
      // (a four-line headline).
      h1 = tr("You're ready.");
      lede = tr`Your first signature is on ${localDate(signAt(n + 1))} at ${here(signAt(n + 1))}.`;
      act = calm(asleep(here((n + 1) * DAY + 19 * 3600)));
      const same = h("span.mark.ok", icon("check"), "same");
      const r = (k, sub, v, cls) => h("div", { class: `r${cls ? " " + cls : ""}` }, h("span.k", k, h("small", sub)), h("span.v", v));
      // The day named on the total (2,113,960,865 on
      // release night and 2,117,149,471 here read as a mistake).
      body = h("div.card.tight.mt20.mb24", h("div.eq", { "data-words": "data" },
        hd ? r(`TDH ${O.this} computed for ${dayDate(n)}`, `across ${fmt(hd.identity_count)} identities`, countsBurns(S, n) ? fmt(hd.total_tdh) : h("span.mark.ok", icon("check"), "done")) : null,
        r(`Second check on ${O.this}`, "a second program, written separately", rec.dual_run && rec.dual_run.outcome === "AGREED" ? same : "–"),
        c ? r("The network's result", `signed by ${plural(c.signing_accounts, "identity", "identities")}`, ownRoot(rec, c) ? same.cloneNode(true) : "differs") : null,
        acct && acct.tdh != null ? r("Your identity", `${acct.wallets.length} wallet${acct.wallets.length === 1 ? "" : "s"}`, [fmt(acct.tdh), " ", h("small", "TDH")], "you") : null));
      const wd = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"][new Date((n + 1) * DAY * 1000).getUTCDay()];
      mm = ringOfDay(n, { idle: `signs ${wd}` });
      break;
    }
    case "waiting": case "ethwait": case "servers": {
      const y = d.prevRec;
      const opens = rec ? rec.window.opens : n * DAY;
      const started = st.now_unix >= opens;
      // "Yesterday's" only when it was yesterday on this machine's calendar
      // (after a day off, the day before it was called
      // yesterday, "with your signature in it").
      const yest = !!y && relDay(y.day, nowU) === "yesterday";
      eyebrow = [started ? dayLabel : dateLabel, tag];
      let next = null;
      // Past this release's horizon the day never comes from Ethereum
      // here: the step is to update, never a wait on Ethereum (rc.25).
      const gone = pastHorizon(S, n);
      // The network can already have a final result while this computer
      // is still checking Ethereum. Neither fact tells us if its key signed.
      const agreedHere = d.net.days.some((a) => a.cycle_day === n && checkedAgreement(a));
      const retrying = !isTest(S) && !!st.data.failing?.words;
      if (gone) {
        h1 = tr("This release no longer reads Ethereum.");
        lede = tr`${O.This} can't work this day out, so it makes no daily signature for it.`;
        T.status = horizonNeeds(S) ? "need" : "calm";
      } else if (started && (retrying || agreedHere)) {
        T.status = "wait";
        h1 = agreedHere ? "The network agreed on the day's TDH." : tr("Waiting for Ethereum.");
        lede = retrying
          ? `${O.This} is retrying its Ethereum checks. Settings › Ethereum shows the latest status.`
          : `${O.This} has no signing result for the day yet. History shows each day's status.`;
      } else if (started && !rec) {
        T.status = "wait";
        h1 = "Waiting for today's record.";
        lede = `History shows previous days. ${O.This} has no signing result for today yet.`;
      } else if (d.state === "waiting" && authorized(S) && st.now_unix >= opens + 20 * 60) {
        T.status = "wait";
        h1 = "Waiting for today's TDH.";
        lede = `${O.This} has no result for today yet. Settings › Ethereum shows the latest status.`;
      } else if (d.state === "waiting") {
        // Ethereum closes no day (B51): the day's TDH is fixed at
        // its last block before midnight UTC, and computed once that block
        // is final. The state, when it ends, and the mechanism behind How?.
        h1 = started ? tr("Waiting for Ethereum.") : tr`${dayDate(n)} starts at ${hereOn(opens, n)}.`;
        lede = started ? tr`${O.This} computes the day's TDH once Ethereum confirms the day's last block, usually by ${here(opens + 20 * 60)}.`
          : tr`${O.This} computes the day's TDH once Ethereum confirms the day's last block.`;
      } else if (d.state === "ethwait") {
        T.status = "wait";
        h1 = tr("Waiting for Ethereum.");
        // Peers already sign while this node waits for its own light
        // client (NetworkView.unheld WAITING: "none of the
        // network's validators can sign yet" when four had signed).
        const u = unheldOf(S, n);
        lede = u && u.why === "WAITING" && u.heard_accounts
          ? tr`Other validators are already signing. ${O.This} signs once it has checked that Ethereum confirmed the day's last block.`
          : tr`${O.This} isn't the cause. The wait comes from Ethereum, so no validator can sign yet.`;
      } else {
        T.status = "wait";
        h1 = tr("Ethereum servers aren't answering.");
        // "add a server" to a holder who has none.
        lede = tr`${O.This} keeps trying others, and signs once one answers.`;
        next = "If you run your own Ethereum node, you can add it in Settings › Ethereum.";
      }
      // Past the horizon: the node's line and Update when it says it, else
      // the next release; never "Nothing to do".
      act = [gone && !step ? h("p.small", horizonStep(S)) : calm(next), y ? ghostCert(yest ? "See yesterday's certificate" : "See the last certificate", y.day) : null];
      body = gone ? null : peersHint(S, O);
      // today's meter when this node holds today's roster, else the last day
      mm = ringOfDay(n);
      if (mm.mode === "connecting" && y) mm = ringOfDay(y.day, { rec: y });
      gl = glance(S, O, d, { noRoot: true, rootP: false, mac: false,
        // Past the horizon no How? on Ethereum's confirmations: this
        // release reads none.
        rootHow: rec && !gone ? howBox(tr`The day's TDH is counted at Ethereum's last block before ${here(rec.window.opens)}. Ethereum confirms it about 13 to 20 minutes later.`, "day", "finality") : null });
      break;
    }
    case "computingearlier": {
      // Waiting for the day before's TDH, which weighs today's signatures
      // (LB5: this said "Waiting for Ethereum" with a 00:20 time).
      eyebrow = [dayLabel, tag];
      h1 = tr`Computing ${dayDate(n - 1)}'s TDH first.`;
      lede = tr`${O.This} needs it to weigh ${dayDate(n)}'s signatures. It signs once it has it.`;
      act = calm();
      body = peersHint(S, O);
      mm = ringOfDay(n, { youWord: "computing" });
      gl = glance(S, O, d, { noRoot: true, rootBig: "Computing…", rootP: tr("Two programs compute it from the same Ethereum data."), mac: false });
      break;
    }
    case "computing": {
      eyebrow = [dayLabel, tag];
      h1 = tr`Computing ${dayDate(n)}'s TDH.`;
      lede = tr`${O.This} computes everyone's TDH from Ethereum with two programs, and signs if they agree.`;
      act = calm();
      body = peersHint(S, O);
      mm = ringOfDay(n, { youWord: "computing" });
      gl = glance(S, O, d, { noRoot: true, rootBig: "Computing…", rootP: tr("Two programs compute it from the same Ethereum data."), mac: false });
      break;
    }
    case "sending": case "sent": {
      eyebrow = [dayLabel, tag];
      // The first signature is the holder's first act as a validator: it
      // heads the screen (it passed as any other day).
      const firstSig = firstSigned(S) === n;
      if (firstSig) eyebrow = [dayLabel, h("span.tag", tr("Your first signature")), tag];
      if (d.state === "sending") {
        h1 = firstSig ? tr("Your first signature.") : tr`${O.This} signed ${dayDate(n)}'s result.`;
        // It goes out as soon as it is signed (D161): this state lasts only
        // until another validator takes it.
        lede = firstSig ? tr`${O.This} signed ${n === net.day1 ? "the network's first day" : `${dayDate(n)}'s result`}. It sends the signature when another validator connects.`
          : tr("It sends the signature when another validator connects.");
        act = calm();
      } else {
        h1 = `${O.This}'s signature is sent.`;
        lede = tr("It counts in the next certificate update, within 15 minutes.");
        act = calm();
      }
      body = peersHint(S, O);
      mm = ringOfDay(n, { youWord: d.state === "sending" ? "signed, sending" : "sent" });
      gl = glance(S, O, d, { rootP: tr`${O.This} signed this result. The certificate fills as other validators sign.`, mac: false });
      break;
    }
    case "window": {
      // One tag after the date (three tags wrapped at 390).
      // An agreed day says so in its tag, with when it is final ("So far" over "Sat 14 Nov is agreed." read as unfinished).
      const agreedNow = c.level === "STRONG";
      // The day's one time state in the tag (dayTime): signing until the
      // close, then final; the date is the headline's.
      const tm = dayTime(S, n, rec, c);
      const due = !tm.final && nowU >= rec.window.final_at;
      dayHead(tm, c);
      part = yourPart(S, n, rec, c, O);
      // One account alone: what that means, behind the ring's How?.
      if (agreedNow && c.signing_accounts === 1) ringHow = FEW_HOW;
      act = [calm(due ? "This validator is still waiting for the final count." : null), ghostCert("See the certificate", n)];
      mm = ringOfDay(n);
      // The other accounts, never "Program B"; the card
      // shows the second program's result just above.
      const others = Math.max(0, c.signing_accounts - (d.own && d.own.in_certificate ? 1 : 0));
      gl = glance(S, O, d, { mac: false, certLink: false, rootP: others ? tr`It matches the result the other ${plural(others, "identity", "identities")} signed${tm.final ? "" : tr(" so far")}.` : tr("No other identity has signed it yet.") });
      break;
    }
    case "final": case "finalwithout": {
      const strong = c.level === "STRONG";
      // The level is the certificate's (B58); one time state in the
      // tag, as every day with a certificate (dayTime).
      dayHead(dayTime(S, n, rec, c), c);
      part = yourPart(S, n, rec, c, O);
      if (strong && c.signing_accounts === 1) ringHow = FEW_HOW;
      // The card is saved from the certificate page (B58).
      act = [calm(d.state === "finalwithout" && !part ? `${O.This}'s signature isn't in this certificate.` : null), ghostCert("See the certificate", n)];
      mm = ringOfDay(n);
      gl = glance(S, O, d, { certLink: false, mac: false });
      break;
    }
    case "missed": {
      const reason = (d.own && d.own.outcome === "NOT_SIGNED" && d.own.reason) || rec.not_signed;
      const why = missWhy(O, reason, rec, S);
      const offline = reason === "OFFLINE";
      const missedLine = offline ? DAY_CARD.offline(spanHere(rec.window.opens, rec.window.closes))
        : reason === "WINDOW_CLOSED" ? DAY_CARD.windowClosed(spanHere(rec.window.opens, rec.window.closes))
          : DAY_CARD.missedWhy(why, O.This, again);
      // On a day the 6529 chain holds a tally of, the chain's card, as an
      // agreed day's: its verdict, the tag, and this computer's part from
      // its read. An attestation the read shows is said, never "didn't
      // sign"; with none, why this computer didn't sign, as its part.
      if (chainBar(S, n)) {
        const cd = chainDayOf(S, n);
        const signedOn = ["included", "signed"].includes(cd.attest.state) || !!(cd.award && cd.award.keys_recorded > 0);
        dayHead(dayTime(S, n, rec, c), c);
        part = chainPart(S, n, O) || (c ? yourPart(S, n, rec, c, O) : null) || (signedOn ? null : { ok: false, line: missedLine });
        if (!signedOn) {
          T.status = "calm";
          T.pillWord = dayWord === "today" ? null : DAY_CARD.missedPill;
        }
        act = [calm(), c ? ghostCert("See the certificate", n) : null];
        mm = ringOfDay(n);
        gl = glance(S, O, d, { certLink: false, mac: false });
        break;
      }
      // This computer didn't sign, and the identity did, from another of
      // its computers: the day as any agreed day, with that said in the
      // holder's line (1 Dec), never "didn't sign" as the headline.
      if (c && c.level === "STRONG" && (c.own_signed || 0) > 0 && yourPart(S, n, rec, c, O)) {
        dayHead(dayTime(S, n, rec, c), c);
        part = yourPart(S, n, rec, c, O);
        act = [calm(), ghostCert("See the certificate", n)];
        mm = ringOfDay(n);
        // this computer computed nothing that day: said so, with the day's
        // count
        gl = glance(S, O, d, { certLink: false, mac: false, rootBig: DAY_CARD.notComputedHere, rootP: signedCount(S, c) });
        break;
      }
      T.status = "calm";
      eyebrow = [dayLabel, tag];
      h1 = DAY_CARD.missedHead(O.This, dayDate(n));
      // The pill says it of that day once the local date has turned
      // ("No vote today" at 00:35 for the day before).
      T.pillWord = dayWord === "today" ? null : DAY_CARD.missedPill;
      // B35's "never a fault" first; the week's rule behind
      // the How? (it read as a penalty on a missed day).
      lede = missedLine;
      // The fold on the Nothing to do line (14 Nov).
      act = h("div.howrow.calmrow", calm(), howBox(WEEK_WORDS, "day", "offline", DAY_CARD.missedLabel));
      mm = ringOfDay(n, { youWord: tr("not signed") });
      gl = glance(S, O, d, { mac: false, rootLabel: DAY_CARD.daysResult, rootP: c ? DAY_CARD.signedBy(c.signing_accounts) : undefined });
      break;
    }
    case "error": {
      T.status = "held";
      const dr = rec.dual_run;
      eyebrow = [dayLabel, tag];
      // "held back its signature" read as sulking, or as
      // kept, delayed or refused: what didn't happen, then why.
      h1 = tr`${O.This} didn't sign ${dayWord === "today" ? "today" : dayDate(n)}.`;
      // One pill, grey (app.js "held").
      T.pillWord = "Held back today";
      lede = tr("Its two programs got different results, so it held back. It tries again tomorrow.");
      const diff = dr && dr.differences && dr.differences.length;
      // What the two programs are for, behind How? ("one
      // of the programs has a bug" read as the holder's). No report
      // request: the node raises an alert when it happens again, and that
      // alert says what to do.
      act = [calm(), howBox(`${diff ? tr`The two programs differ in ${diff === 1 ? "1 place" : tr`${diff} places`}, among ${fmt(rec.header ? rec.header.identity_count : 0)} identities. ` : ""}Two separately written programs compute each day. A bug in either shows up as a difference, never as a wrong signature.`, "day", "twice", tr("What disagreed"))];
      mm = ringOfDay(n, { youWord: tr("held back") });
      gl = glance(S, O, d, { mac: false, rootP: tr("This is today's most-signed result. Your own isn't shown while the two programs disagree."), seal: false });
      break;
    }
    case "differs": {
      const most = [rec.certificate, ...(rec.other_roots || [])].filter((x) => x && x.cycle_root !== rec.cycle_root).sort((a, b) => b.signed_weight - a.signed_weight)[0];
      eyebrow = [dateLabel, tag];
      // 1 Dec: the day first, as any agreed day ("Tue 1 Dec is
      // agreed."), then this computer's part in one line, and no "Other
      // result" in the bar. Signing a different result isn't a fault (P53
      // §13.1); the developers compare the two behind How?. Where the
      // agreed result is this computer's own (an older node's DIFFERS for a
      // split day), its line is any agreed day's.
      const agreedOther = !!(most && most.level === "STRONG");
      T.status = "ok";
      const mine = !!c && ownRoot(rec, c);
      // On a day the 6529 chain holds a tally of, the chain's card, as an
      // agreed day's, never the network's "two results"
      const onChain = !!chainBar(S, n);
      if (onChain || agreedOther || (c && c.level === "STRONG")) {
        const top = onChain ? c || most : agreedOther ? most : c;
        dayHead(dayTime(S, n, rec, top), top);
        // where the 6529 chain holds the day's tally, its read says whether
        // this computer's signature counted; where it says nothing, the
        // line as before
        const fromChain = mine ? null : chainPart(S, n, O);
        if (mine) part = yourPart(S, n, rec, c, O);
        else if (fromChain) part = fromChain;
        else {
          // the second-result line is this computer's own here (the
          // chain's, where it holds the day's tally, stays)
          if (!chainBar(S, n)) extra.length = 0;
          part = { ok: false, line: DAY_CARD.signedOther(O.This) };
        }
      } else {
        h1 = DAY_CARD.twoResultsHead(dayDate(n));
        lede = DAY_CARD.twoResultsLede;
      }
      act = [calm(), mine || onChain ? null : howBox(DAY_CARD.twoResultsHow, "certificate", "strong", DAY_CARD.twoResultsLabel),
        ghostCert("See the certificate", n)];
      mm = ringOfDay(n);
      break;
    }
    case "elsewhere": {
      // What it saw, in one sentence, and what to do (rc.7: one
      // plain sentence, what happened, what to do): keep one computer,
      // stop the other, sign again here if this is the one kept. Never
      // Replace on the other one: the key is the same key, so a new
      // authorization without it would stop it here too.
      T.status = "need";
      T.alerts = 1;
      T.noDot = true;
      eyebrow = [dateLabel, tag];
      const ks = keysElsewhere(S);
      h1 = tr`${O.This} stopped signing.`;
      lede = elsewhereLede(ks[0], O);
      act = elsewhereSteps(S, A, O, ks);
      body = elsewhereMore(S, O, ks);
      mm = ringOfDay(n);
      break;
    }
    case "grantchanged": {
      // The account's authorization changed, or went away, and this
      // computer didn't submit it (the safety lane's GRANT_CHANGED): what a
      // stolen wallet does, so it leads over what its grant brings about.
      // The node's facts, then the two ways on: the holder's own change
      // from another computer, dismissed here, or the stolen wallet's steps.
      T.status = "need";
      T.alerts = 1;
      T.noDot = true;
      eyebrow = [dateLabel, tag];
      const al = grantChangedAlert(st);
      const w = grantChangedWords(al);
      h1 = w.h1;
      lede = w.lede;
      ownPrimary = true;
      // More than one change that day: Today shows the latest only, and
      // That was me would dismiss them all (review 4), so it stays on
      // History's row, beside every change's words.
      act = [h("p.small", w.small || GRANT_CHANGED_WHO),
        h("div.btns.mt12", btn(tr("What to do"), { href: "/help/keys#wallet", cls: "btn-primary", arrow: true }),
          w.many ? btn(tr("See every change"), { href: "/history", cls: "btn-ghost" })
            : al && A ? btn("That was me", { cls: "btn-ghost", on: () => A.control({ command: "acknowledge", id: al.id, raised_unix: al.raised_unix }, GRANT_CHANGED_DISMISSED) }) : null)];
      mm = dayMeterModel(S, O, n);
      break;
    }
    case "datastore": {
      // Its Ethereum data won't open (DATA_STORE): nothing it
      // says of the history or the day holds meanwhile, so the step leads.
      T.status = "need";
      T.alerts = 1;
      T.noDot = true;
      eyebrow = [dateLabel, tag];
      h1 = tr`${O.This} can't open its Ethereum data.`;
      lede = tr("Another program holds its folder, or its files are damaged. The log says which. It tries again every 30 seconds.");
      // The log, one step away: the app's window opens it; a browser says
      // where it is (review, final 2).
      ownPrimary = appTalks(S);
      act = ownPrimary ? h("div.btns", btn(tr("Show the log"), { on: () => tellApp("show-log") }))
        : h("p.small", tr("Find the log at "), h("code", "logs/validator.log"), tr(" in the data folder."));
      mm = ringOfDay(n);
      break;
    }
    case "offline": case "portal": {
      // Short, and nothing to press: it goes on by itself once the
      // network lets it.
      T.status = "busy";
      eyebrow = [dateLabel, tag];
      const off = d.state === "offline";
      h1 = off ? tr("No internet connection.") : tr("This network may need you to sign in.");
      // (rc.10: as Welcome says it, Today's answer within 40 words)
      lede = off ? tr`${O.This} can't reach the internet. It goes on by itself once it can.` : tr("Open any web page in a browser to sign in. Then it goes on by itself.");
      act = nowLine(S, torWay(S));
      body = eventsFold(S);
      mm = ringOfDay(n);
      gl = glance(S, O, d, { noRoot: true, mac: false, rootBig: tr("Waiting to connect"), rootP: tr("Today's result is computed as soon as it connects.") });
      break;
    }
    case "torblocked": {
      // Nothing needs the holder while it still tries a way in by itself;
      // once every way failed, the holder can act (rc.7).
      const w0 = torWay(S);
      // Lost after it was connected here (tor.use LOST): it reconnects by
      // itself, and the node takes no Connect without Tor until a way in
      // fails after the loss, so no options yet.
      const lost = w0.lost;
      // rc.13: the proxy Tor goes through isn't answering: the holder can
      // act at once (open its program, or stop using it).
      const proxyDown = w0.proxyDown;
      const waiting = !proxyDown && (lost || (w0.canBridges && !w0.allFailed));
      T.status = waiting ? "busy" : "need";
      T.alerts = waiting ? 0 : 1;
      T.noDot = true;
      // The needs-you pattern (docs/ui-words.md): the problem, what may fix
      // it, one button, the last resort behind How?. No strip over the
      // headline that says the same.
      eyebrow = [dateLabel, tag];
      h1 = proxyDown ? tr("The proxy for Tor isn't answering.") : lost ? tr("Tor stopped working on this network.") : tr("Tor is blocked on this network.");
      const closes = rec ? rec.window.closes : null;
      // B118, B119: what is happening, what it is doing about it, and the
      // three things the holder can do, in the order of B118 and B119.
      const w = torWay(S);
      // "This computer" once (2 Dec: twice in two sentences)
      const said = torBlockedLede(w, O, { noTrying: true });
      const who = said.includes(O.This) ? "It" : O.This;
      lede = `${said} ${closes != null && nowU < closes ? tr`${who} can still sign today until ${here(closes)}.` : tr`${who} signs again once Tor gets through.`}`;
      if (proxyDown) lede = `${PROXY_DOWN_DO} ${closes != null && nowU < closes ? tr`${O.This} can still sign today until ${here(closes)}.` : tr`${O.This} signs again once Tor gets through.`}`;
      // What Tor does: on one line with Where to get bridges under Add
      // bridges, with the proxy's How?, under the line when Tor was lost,
      // or beside What these are while it tries bridges by itself (the
      // correctness review, 14 Nov: never in the lede's middle, never
      // gone).
      // Help's page once on the screen: step 2 of the options card has it,
      // so these folds stand alone wherever the card shows (all but lost)
      const torHow = howBox(TOR_HOW, lost ? "privacy" : null, lost ? "blocked" : null, tr("What Tor does"));
      // "where you live" overstated what an address shows.
      // Where to get bridges: Welcome's How? (lib.js bridgesHow), with the
      // site's name, a QR code for the phone and Copy for the full address
      // (the address's query read as an ice cream, and
      // "an unlisted entrance" as something illegal; merge: one card for
      // Welcome and Today). Plain bridges work with any release, and from
      // rc.8 obfs4 ones too, through the lyrebird it ships (node-net
      // hosts.rs).
      // What it is doing now, each way into Tor with its result, what the
      // holder can do, and the service's recent events (rc.7). An
      // older node can't try bridges: Add bridges stays its one button.
      // The line of what it is doing, unless the options' first step says
      // it (every bridge failed, its next try); an older node, or one with
      // only Tor's relays, keeps Add bridges as its one button.
      const live = w.allFailed && w.bridges ? null : nowLine(S, w);
      const admin = !!(S.session && S.session.mode === "node" && S.session.admin);
      // The folds on one line under the button (14 Nov: two folds
      // stacked, each alone on its line).
      act = proxyDown ? [admin ? h("div.btns", stopProxy(A, "btn-primary")) : null, h("div.howrow.mt8", proxyDownHow(w, false), torHow)]
        : lost ? [live, h("div.howrow.mt8", torHow)]
          : [live, w.bridges ? null : [h("div.btns", btn(tr("Add bridges"), { href: "/settings#bridges", cls: "btn-primary" })), h("div.howrow.mt8.mb16", bridgesHow(), torHow)]];
      // While it tries bridges by itself, What Tor does sits beside What
      // these are under the ways it tried.
      body = [lost ? null : torOptions(S, A, O, w, { first: w.bridges, torHow: w.bridges && !proxyDown }), eventsFold(S)];
      mm = ringOfDay(n);
      // The glance cards only while it still tries by itself; once it needs
      // the holder, the page is the problem and what to do (rc.8: over 120
      // words at 1440 once Connect without Tor is offered).
      gl = waiting ? glance(S, O, d, { noRoot: true, mac: false, rootBig: tr("Waiting to connect"), rootP: tr("Today's result is computed as soon as Tor connects.") }) : null;
      break;
    }
    case "excluded": {
      T.status = "need";
      T.alerts = 1;
      T.noDot = true;
      const until = d.me.excluded_until;
      eyebrow = [tag];
      // "excluded" read as banned. "was
      // I hacked?", and an 11-word headline: the state, then what happened
      // and what is safe, the fix, and the causes behind How?.
      // excluded_until is the first day it counts again (exclusion.rs
      // Incident::ends).
      h1 = tr`Your identity isn't counted until ${dayDate(until)}.`;
      lede = tr("One of its keys signed two results for one day. Your NFTs and funds are safe.");
      const copied = O.os === "mac" ? "such as a restored backup or a new Mac set up with Migration Assistant" : O.os === "win" ? "such as a restored backup or a new PC set up with a transfer tool" : "such as a restored backup or a copy of the disk";
      // One step ("Stop every key" first frightened
      // readers, and isn't needed: every key of the faulting authorization
      // is barred for the account, exclusion.rs, and a newer authorization
      // replaces it, P53 §5.4).
      // The headline says the day (14 Nov: said twice).
      act = [h("p.small", tr("A new key counts from then.")),
        h("div.btns.mt12", btn(tr("Make a new key"), { href: "/keys/replace", icon: "key", cls: "btn-primary" })),
        howBox(tr`Most often a copy of ${O.this}'s validator folder ran on another computer, ${copied}. Less often someone copied the key.`, "keys", "fault", tr("Why it happened"))];
      body = h("p.small.dim.mt20", tr("Its old keys can't sign for it again. If your identity runs on other computers too, make a new key on each and add them in Keys."));
      mm = ringOfDay(n, { youWord: tr("not counted"), idle: "not counted" });
      break;
    }
    case "ended": {
      // Every key stopped by the holder's own signature: the same words as
      // Leave, the record kept, the way back.
      T.status = "stopped";
      const Rec = record(S);
      const n0 = Rec.certs;
      eyebrow = [label(tr("Stopped")), tag];
      h1 = tr("You've stopped validating. Thank you.");
      // The day it stopped: the grant's, where this page holds it (the node's
      // ENDED standing alone names no day).
      const endDay = g && g.effective_from_day != null ? g.effective_from_day : null;
      lede = tr`${O.This} signs nothing${endDay != null ? ` from ${dayDate(endDay)}` : " for your identity"}. ${n0 ? certsStay(n0, "it") : tr("Your authorization stays in the record.")}`;
      // Only the days signed: empty slots after the stop read as days
      // missed.
      const signedDays = keyDays(S, Math.max(st.today - 13, (firstSigned(S) ?? st.today)), st.today).filter((x) => x.st === "signed").map((x) => ({ ...x, today: false }));
      body = Rec.total ? h("div.card.tight.mt20.mb24", h("span.label", tr("Your record")), signedDays.length ? quilt(signedDays) : null, h("p.cap.mt8", [recordWords(Rec), signedDayOne(S) ? "signed the network's first day" : null].filter(Boolean).join(" · "))) : null;
      act = h("div.btns", btn(tr("Validate again"), { href: "/setup/authorize", icon: "wallet" }), h("a.btn.btn-quiet", { href: "/leave/uninstall", "data-nav": "" }, tr("Remove the app")));
      // The network carries on, as the holder helped start it
      // (an empty day): its newest final day, else today.
      const goesOn = d.finals[0] || null;
      mm = goesOn ? ringOfDay(goesOn.cycle_day, { youWord: "stopped" }) : ringOfDay(n, { youWord: "stopped", idle: "stopped" });
      if (goesOn) mm.caption = `The network carries on · ${plural(goesOn.signing_accounts, "identity", "identities")} signed ${dayDate(goesOn.cycle_day)}`;
      break;
    }
    case "notcounted": {
      T.status = "need";
      T.alerts = 1;
      eyebrow = [dateLabel, tag];
      h1 = tr("Your authorization doesn't count today.");
      const known = noTdh(S);
      // Why, and from when a new signature counts (rc.10), where the node
      // says why (authorization_note); else the words before.
      const nw = noteWords(authNote(d.me));
      // rc.26: only a wallet that left the account lists the key. Signing
      // it again would keep that old listing beside the new one: a new key,
      // signed by a wallet in the account, is the way (Keys says so too).
      const left = d.me && d.me.departed_only ? (d.me.departed_wallets || [])[0] || null : null;
      if (d.me && d.me.departed_only) {
        lede = tr`Only an old authorization from ${left ? short(left) : "a wallet"}, which left your identity, lists key ${keyCode(d.me.key.pubkey)}. Replace it with a new key.`;
        act = h("div.btns", btn(tr("Replace with a new key"), { href: "/keys/replace", icon: "swap" }));
        mm = ringOfDay(n, { youWord: tr("not counted"), idle: "not counted" });
        break;
      }
      // rc.26: two accounts' authorizations list the key, or it is barred
      // (KeyView.uncountable): signing again doesn't count it from
      // tomorrow; a new key does.
      if (d.me && d.me.uncountable) {
        lede = d.me.uncountable === "POOLED" ? tr`Two identities' authorizations list key ${keyCode(d.me.key.pubkey)}, so it counts for neither. Replace it with a new key.` : tr`Key ${keyCode(d.me.key.pubkey)} can't count for its identity. Replace it with a new key.`;
        act = h("div.btns", btn(tr("Replace with a new key"), { href: "/keys/replace", icon: "swap" }));
        mm = ringOfDay(n, { youWord: tr("not counted"), idle: "not counted" });
        break;
      }
      lede = nw ? nw[0] : known ? NO_TDH_LEDE : NOT_COUNTED_LEDE;
      act = [h("div.btns", btn(tr("Sign again"), { href: "/setup/authorize", icon: "wallet" })), nw ? h("p.small.mt8", signAgainWhen(S)) : null,
        nw ? (nw[1] ? howBox(nw[2], "keys", "authorize", nw[1]) : null) : known ? null : howBox(NOT_COUNTED_HOW, "keys", "authorize", tr("Another cause"))];
      mm = ringOfDay(n, { youWord: tr("not counted"), idle: "not counted" });
      break;
    }
    case "paused": case "clock": case "notgranted": case "signerstate": case "nokey": {
      // An earlier authorization listed this key (the newest doesn't).
      const wasListed = onceListed(S, d.me);
      // The node paused it, not the holder: its settings couldn't be read
      // (safety lane, node.rs SETTINGS), and the holder checks them before
      // resuming (review, slice 2c: "You paused it").
      const lostSettings = settingsLost(st);
      // Another alert needs the holder while paused: Resume stays, and
      // History is a press away (review, slice 2c).
      const alsoNeeds = !lostSettings && holderStep(S) === "alert";
      const copy = {
        // History said a missed week costs nothing; both
        // true, as P53 §6.2 and D157 put it, and only if no other computer
        // of yours signs. The week's rule behind How?.
        paused: lostSettings ? [settingsNeeds(st) ? "need" : "calm", "Signing is paused.", `${O.This} couldn't read which keys are retired or stopped, so it paused signing. Resume once your keys look right.`]
          : [alsoNeeds ? "need" : "calm", "Signing is paused.", `You paused it${st.paused_unix ? ` on ${whenHere(st.paused_unix)}` : ""}. A paused day is never a fault.`],
        // Where the setting is.
        // Off by a measured amount; or not checked yet, with the day's
        // steps held until it is (the safety lane's CLOCK wait).
        clock: st.clock.health === "OFF" ? ["need", `${O.This}'s clock is ${plural(Math.abs(Math.round((st.clock.offset_secs || 0) / 60)), "minute")} off.`, `It won't sign until the clock is right. ${clockFix(O)}`]
          : clockHeld(st) ? ["need", `${O.This} can't check its clock.`, "It hasn't been able to for more than an hour, so it doesn't sign. Check its internet connection."]
            : ["calm", `${O.This} can't check its clock yet.`, "It doesn't sign until it has compared its clock with Ethereum's servers."],
        // Only when the newest authorization really leaves this key out;
        // "no longer" only for a key an earlier one listed (a new computer's key, never listed, was told it was removed).
        notgranted: ["calm", g ? (wasListed ? "This key is no longer in your authorization." : `${O.This}'s key isn't in your authorization yet.`) : "This key isn't authorized yet.",
          g ? (wasListed ? `Your identity's authorization (#${g.auth_version}) doesn't list it, so ${O.this} doesn't sign. Add it back with one signature.`
            : `Your identity's authorization (#${g.auth_version}) lists other keys. Add this one with one wallet signature.`)
            : "Sign one message with a wallet in your identity. It costs no gas."],
        signerstate: ["need", SIGNER_STATE_TITLE, "To be safe it won't sign again. A new key fixes it, and your NFTs and funds are safe."],
        nokey: ["setup", "Finish setup to start signing.", `${O.This} is running but has no key yet.`],
      }[d.state];
      // What each holds behind its How?: [text, topic, section, summary].
      const how = {
        paused: [WEEK_WORDS, "day", "offline", "Paused days"],
        notgranted: wasListed && g ? ["That happens when a wallet in your identity signs a new list of keys without this one, for example from another computer. To stop instead, use Settings › Leave.", "keys", "lost", "Why it isn't listed"] : null,
        signerstate: [SIGNER_STATE_WHY, "keys", "files", "Why it happened"],
      }[d.state] || null;
      T.status = d.state === "paused" && copy[0] !== "need" ? "paused" : copy[0];
      if (T.status === "need") T.alerts = 1;
      eyebrow = [dateLabel, tag];
      h1 = copy[1];
      lede = copy[2];
      if (d.state === "paused") resumeShown = true;
      // What needs the holder first, as the pill and the CLI rank it;
      // Resume beside it.
      act = [h("div.btns", d.state === "paused" ? (lostSettings ? [btn(tr("Check your keys"), { href: "/keys", cls: "btn-primary", arrow: true }), resumeButton(A, "btn-ghost")]
        : alsoNeeds ? [btn(tr("See what needs you"), { href: "/history", cls: "btn-primary", arrow: true }), resumeButton(A, "btn-ghost")] : resumeButton(A))
        : d.state === "nokey" ? btn(tr("Set it up"), { href: "/setup/welcome", arrow: true })
          // Waiting for the clock, not held yet: another alert that needs
          // the holder gets its step (review, slice 2f).
          : d.state === "clock" ? (st.clock.health !== "OFF" && !clockHeld(st) && step === "alert" ? calm() : null)
            : d.state === "notgranted" ? btn(g ? (wasListed ? tr("Add this key back") : tr("Add this key")) : tr("Authorize with your wallet"), { href: g ? "/keys/add" : "/setup/authorize", icon: "wallet" })
              : btn(tr("Replace this key"), { href: "/keys/replace", icon: "swap" })),
        how ? howBox(how[0], how[1], how[2], how[3]) : null];
      // No day it counts from on the ring while paused (rc.5): it
      // signs once resumed.
      mm = ringOfDay(n, { youWord: d.state === "paused" ? "paused" : "not signing", idle: d.state === "paused" ? "paused" : "not signing", ...(d.state === "paused" ? { from: null } : {}) });
      break;
    }
    default: {
      h1 = tr("Everything is working.");
      lede = "";
      mm = ringOfDay(n);
    }
  }
  // Before a newer release is out there is nothing to install, so a day
  // that needs a look of its own shows that alone (the December strip over a held-back day).
  const busyDay = ["error", "differs", "excluded", "torblocked", "clock", "signerstate", "notcounted", "grantchanged"].includes(d.state);
  const newerOut = updateAvailable(S) || !!(updateView(S) && updateView(S).newer);
  if (!banner && !urgent && (newerOut || !busyDay)) {
    const dl = deadline(S);
    const due = updateDue(S);
    const u = updateView(S);
    // A newer release to install: not one 6529's list marks unsafe itself.
    const inst = !!(u && u.newer && u.latest && !u.latest_unsafe);
    const what = inst ? tr`Install ${u.latest}` : tr("Install the next release");
    // The list's own deadline (a version below its min_supported). The
    // horizon has no strip: the node's alert says it, in Today's action
    // slot and History (rc.25).
    const day = dl.show ? dayDate(dueDay(S)) : "";
    // A release that installs by itself: no step, what it does.
    const auto = autoHandles(S);
    // Windows' restart to finish it, whatever the switch says: the step.
    if (dl.show && restartStep(S)) banner = h("div", { class: "banner update need" }, h("div.wrap", icon("down"),
      h("span.long", rich(`**${restartStep(S)}**`)),
      h("span.short", rich(`**${restartStep(S)}**`)),
      h("span.act", btn(tr("Update"), { href: "/update", cls: "btn-sm btn-primary" }))));
    else if (dl.show && auto) banner = h("div", { class: `banner update ${dl.rose ? "need" : "you"}` }, h("div.wrap", icon("down"),
      h("span.long", rich(autoSays(S, true))),
      h("span.short", rich(`**${u.latest} installs by itself.**`)),
      h("span.act", btn(tr("Update"), { href: "/update", cls: "btn-sm btn-ghost" }))));
    // The updater goes back, or checks the release before: its sentence.
    else if (dl.show && autoBusyElse(S) && u.newer && !backRestart(u.auto.waiting_for)) banner = h("div", { class: "banner update you" }, h("div.wrap", icon("down"),
      h("span.long", rich(`**${u.auto.waiting_for}** ${CHECK_TAKES}`)),
      h("span.short", rich(`**${u.latest} doesn't install now.**`)),
      h("span.act", btn(tr("Update"), { href: "/update", cls: "btn-sm btn-ghost" }))));
    // It went back from the release here: no step, the next one installs.
    else if (dl.show && autoWentBack(S)) banner = h("div", { class: "banner update you" }, h("div.wrap", icon("down"),
      h("span.long", rich(wentBackWords(S, true))),
      h("span.short", rich(`**${u.latest} doesn't install by itself.**`)),
      h("span.act", btn(tr("Update"), { href: "/update", cls: "btn-sm btn-ghost" }))));
    else if (dl.show) banner = h("div", { class: `banner update ${dl.rose ? "need" : "you"}` }, h("div.wrap", icon("down"),
      h("span.long", rich(`**${what} ${dl.passed ? "now" : `before ${day}`}.**${due.reason ? ` ${sentence(due.reason)}` : ""}`)),
      // As the long text (review, final 2).
      h("span.short", rich(inst ? (dl.passed ? "**Update now.**" : `**Update before ${day}.**`) : `**${what} ${dl.passed ? "now" : `before ${day}`}.**`)),
      // "Update" only when there is one to install (an
      // Update button with nothing out).
      h("span.act", btn(inst ? tr("Update") : tr("Details"), { href: "/update", cls: "btn-sm btn-primary" }))));
    // Counted as needing the holder only with a release to install. The
    // horizon's line counts too, while the node says it needs the holder.
    if ((dl.show && dl.need) || horizonNeeds(S)) { T.status = "need"; T.alerts = (T.alerts || 0) + 1; }
  }
  if (!T.status || T.status === "ok") {
    if (["ethwait", "servers"].includes(d.state)) T.status = "wait";
  }
  // After local midnight the eyebrow names yesterday's result: one plain
  // line says why.
  if (ld === n + 1 && ["computingearlier", "computing", "sending", "sent", "window", "final", "finalwithout", "missed", "error", "differs"].includes(d.state)) {
    extra.push(h("p.cap.mt12.midnight", tr`It's past midnight here. The network's next day starts at ${here((n + 1) * DAY)}.`));
  }
  // Paused after today's signature went out: today stands, and says so.
  // Resume is the action slot's (holderStep), so it shows once.
  if (d.paused) {
    T.status = "paused";
    extra.push(h("div.card.tight.dashed.mt16", h("div.row", icon("pause", "g dim"), h("b", tr("Signing is paused from tomorrow."))),
      // Made before the pause, whenever it went out (it
      // was sent 8 s after the pause).
      h("p.small.dim.mt4", settingsLost(st) ? tr("Today's signature was made before signing was paused, so today counts.") : tr("Today's signature was made before you paused, so today counts."))));
  }
  // A paused computer always offers Resume (B89), whatever ranks above the
  // pause: a key stopped elsewhere, no internet, a sign-in page, Tor
  // blocked, the clock, an exclusion, an urgent release (LB2).
  if (st.signing_paused && !resumeShown) act = [act, resumeAct(S, A, O, calledOut || ownPrimary)];
  // A replaced key: the old one signs today, the new one from its day
  // (Today forgot the old key's signature).
  const prev = st.keys.slice(1).find((k) => k.granted_for);
  if (d.me && prev && d.from != null && d.from > n && !["ended", "nokey", "empty"].includes(d.state)) {
    extra.push(h("div.card.tight.dashed.mt16", h("div.row", icon("swap", "g dim"), h("b", tr`${keyCode(prev.key.pubkey)} signs today, and ${keyCode(d.me.key.pubkey)} takes over from ${dayDate(d.from)}.`)),
      h("p.small.dim.mt4", tr("Your newest authorization lists the new key. The old one's signatures stay in the record."))));
  }
  // Every key stops from a later day (an empty authorization): today still
  // counts, and Today says when it ends.
  if (d.stopping && d.state !== "ended") {
    extra.push(h("div.card.tight.dashed.mt16", h("div.row", icon("stop", "g dim"), h("b", tr`Your keys stop from ${dayDate(d.stopping)}.`)),
      h("p.small.dim.mt4", tr("Your newest authorization lists no keys. Until then nothing changes, and every signature already made stays in the record."))));
  }
  // The network signed more than one result for the day, and this
  // computer's is the day's own (the node's day.split, 0.29.1): a quiet
  // line about the network, never "Other result", nothing to do.
  // Said once: the states with the day's figures say it themselves
  // (dayHead), with its share.
  // Where the 6529 chain holds the day's tally with no second result, the
  // ring is of one result and so is the day: no line (0.31.1).
  if (d.split && d.state !== "differs" && !extra.some((x) => x && /splitnote/.test(x.className || ""))) {
    const two = splitNote(S, n, rec, c);
    if (two || !chainBar(S, n)) extra.push(h("p.cap.mt12.switchnote.splitnote", icon("info", "g dim"), h("span", two || DAY_CARD.otherSeenWhen(dayWord))));
  }
  // The switch to signed TDH, before its day (D168): an info line, never
  // an alert; nothing to do.
  const sw = switchNotice(S);
  if (sw) extra.push(h("p.cap.mt12.switchnote", { "data-words-exempt": "switch-notice", "data-today": String(n), "data-until": String(sw.from) }, icon("info", "g dim"), h("span", sw.line, " ", howBox(SWITCH_HOW, null, null))));
  // A newer release, said where Today starts and linked to Update
  // (on a wide screen the only sign was a small dot by
  // Settings). An urgent one has the red strip; the deadline its own.
  // Not beside the action slot's restart, which names the release.
  if (!urgent && step !== "auto" && updateAvailable(S) && !(banner && /update/.test(banner.className || ""))) {
    const u = updateView(S);
    // While the updater goes back, or checks the release before: its
    // sentence, as Update gives it.
    // One it went back from: why it doesn't install.
    // An urgent one that installs by itself: what it does.
    const off = offRestart(S);
    const said = imageRestart(u) || (off && off.installed ? tr`${off.installed} is installed. Windows finishes it at its next restart.`
      : autoBusyElse(S) ? u.auto.waiting_for
      : autoWentBack(S) ? tr`This validator went back from ${u.latest}, so it doesn't install it by itself.`
        : urgentQuiet(S) && autoHandles(S) ? autoSays(S)
          // Installing now: that, not "available".
          : autoNextStep(S) && u.auto.state === "INSTALLING" ? tr`This validator is installing ${u.latest} by itself now.`
            // Listed unsafe itself: nothing installs it.
            : u.latest_unsafe ? tr`${u.latest} is listed as unsafe, so it isn't installed.` : tr`${u.latest} is available. See what's new`);
    extra.push(h("p.cap.mt12.todayupd", icon("down", "g"), " ", h("a", { href: "/update", "data-nav": "" }, said)));
  }
  // Never "All good" beside the rose Tor banner.
  if ((T.status === "ok" || T.status === "authorized" || !T.status) && st.mode !== "rack" && torUse(st) === "OFF" && S.session && S.session.mode === "node") { T.status = "toroff"; T.pillWord = null; }
  if (urgent || step === "mixed" || step === "auto") T.status = "need";
  if (calledOut) { T.status = "need"; T.pillWord = null; }
  const participation = mm && todayParticipation(S, mm);
  if (mm) {
    if (participation) mm.cutoff = participation.cutoff;
    fig = ringFig(S, A, mm, { key: "today" });
    cap = mm.caption || leanCaption(mm, O);
    you = meterYou(O, mm);
  }
  // Every state puts its answer first on a phone, the figure after it
  // (the ring split the headline from its lede).
  const eb = (Array.isArray(eyebrow) ? eyebrow.flat(2) : [eyebrow]).filter(Boolean);
  // Not over a changed authorization: its lede says whether this
  // computer's key stays, and the answer keeps within 40 words.
  // A day with its figures says the holder's part under the count (part),
  // never also the signed line over the headline.
  const signedLine = d.state === "grantchanged" || part ? null : signedToday(S, d, ld);
  const main = h("main#main.anim", { tabindex: "-1" }, h("div.wrap",
    h("section.hero.act-first",
      h("div.htext",
        eb.length ? h("div.eyebrow.rise", { "data-answer": "" }, eb) : null,
        signedLine ? h("p.signedline.rise", { "data-answer": "" }, icon("checkc", "g"), h("span", signedLine)) : null,
        h("h1.display.rise.d1", { "data-answer": "" }, h1),
        lede ? h("p.lede.rise.d2", { "data-answer": "" }, lede) : null,
        part ? h("p.signedline.yourpart.rise.d2", { "data-answer": "" }, icon(part.ok ? "checkc" : "ring", part.ok ? "g" : "g dim"), h("span", part.line)) : null,
        // The action slot ("Nothing to do", or the one thing to do) right
        // under the lede, the detail after it.
        h("div.rise.d3.hbody", momentCard(S, A, d.state), h("div", { "data-answer": "" }, act), extra, body)),
      // The ring, its line for yours on a phone, the caption, then one row
      // of links (rc.18: one alignment in the block).
      h("figure.figure.hfig", fig, you, mm ? ringCaption(S, mm, O, { cap, after: participation && participation.caption, how: cap ? howBox(ringHow || agreedHow(!!mm.dayOne), "certificate", ringHow ? "weight" : "strong", ringHow ? tr("Who signed it") : tr("What agreed means")) : null }) : null,
        // Who the arcs are, from Today (rc.8: "somewhere very obvious").
        mm ? ringFoot(fig, h("a.tovalidators", { href: "/network#who", "data-nav": "" }, tr("See the validators"), " ", icon("arrow", "gi"))) : null,
        // The day's TDH on the chain, once the chain agrees days (rc.25):
        // its five steps under the ring and its links.
        // This computer by that name, as the holder's line says it
        // (1 Dec: "Your validator" beside "your identity" never said which).
        mm ? dayLine(S, n, { who: O.This, mine: O.This, title: tr("On the 6529 chain"), ...todaySteps(mm, n), unseen: unseen(S, d) }) : null)),
    // What the updater did last, then What's new, each until it is closed
    // (notes.js).
    autoLastCard(S, A),
    whatsNewCard(S, A),
    gl));
  return { top: T, banner, main, tab: "home", title: tr("Today"), derived: d };
}

// Why this node holds no certificate for a past day, only as far as it
// knows ("it wasn't connected that day" on a
// node that was connected and fetching its history).
export function unheldOf(S, day) {
  return ((S.network && S.network.unheld) || []).find((u) => u.cycle_day === day) || null;
}
// The ring two validators report for a day this node holds no certificate
// of (NetworkView.unheld): the keys that signed, of the keys on that
// certificate's roster, and its signed weight for the arc (
// heard_keys, heard_roster_keys, heard_weight_ppm; a joiner's ring stayed
// a hollow track through day one). From an older build only the accounts:
// then the beads count accounts and no arc is drawn. Null when fewer than
// two validators said.
export function heardRing(u) {
  if (!u || !(u.heard_accounts > 0)) return null;
  const keys = u.heard_keys > 0 ? u.heard_keys : null;
  const roster = keys && u.heard_roster_keys >= keys ? u.heard_roster_keys : null;
  const weight = keys && u.heard_weight_ppm > 0 ? Math.min(1, u.heard_weight_ppm / 1e6) : null;
  return { k: keys || u.heard_accounts, n: roster, keys: !!keys, weight, accounts: u.heard_accounts, final: !!u.heard_final, strong: !!u.heard_strong, level: u.heard_strong ? "STRONG" : null };
}
// What peers said of a day this node holds no certificate of, in words,
// unchecked here; null when fewer than two said (NetworkView.unheld).
export function heardWords(u) {
  if (!u || u.heard_accounts == null) return null;
  return tr`Two validators say ${plural(u.heard_accounts, "identity", "identities")}${u.heard_strong ? tr` with more than ${"2/3"} of the counted TDH` : ""} signed it${u.heard_final ? ", and it is final" : ""}`;
}
export function notHeldWhy(S, day) {
  const r = recordOf(S, day) || (S.details[day] && S.details[day].record) || null;
  const o = ownKey(r);
  const u = unheldOf(S, day);
  // The node's own reason first. NOT_HEARD and WAITING are
  // its words for a day it ran through with the history.
  if (u && u.why === "NOT_HEARD") return tr("This validator ran that day and held the network's history, but no certificate of the day reached it.");
  if (u && u.why === "WAITING") return tr("It is still being signed, and this validator is waiting for the day's data.");
  const why = (u && u.why) || (o && o.reason) || (r && r.not_signed) || (r && r.waiting) || null;
  if (why === "BEFORE_HISTORY" || why === "WAITING_HISTORY") return tr("It was signed before this validator had the network's history, so it never received that day's certificate.");
  if (why === "BEFORE_START") return tr("It was signed before this validator first ran, so it never received that day's certificate.");
  if (why === "WINDOW_CLOSED") return tr("This validator did not sign in time. It has no certificate for that day.");
  if (why === "OFFLINE") return tr("This validator was off or asleep while that day was signed, so it never received the day's certificate.");
  return tr("This validator never received that day's certificate.");
}

// A path in one separator style: a mixed one ("D:/v/dn\node-4") takes
// the backslash its Windows part implies; a path in one style is kept.
export function normPath(p) {
  if (p == null) return null;
  const t = String(p);
  return t.includes("/") && t.includes("\\") ? t.replace(/\//g, "\\") : t;
}

// ---------------------------------------------------------------- the certificate (§5.6)
// A day this validator holds no certificate of. Release night names the
// network's first day and shows the frame its certificate fills, never the
// day before the network ("CERTIFICATE · SAT 31 OCT" and 600
// px of black); a day final on the network while this validator still
// checks its history says so ("No certificate here yet"
// beside Today's "Day one is final.").
export function certificateAhead(S, O, day) {
  const st = S.status;
  const net = netFacts(S);
  const now = S.now ? S.now() : st.now_unix;
  const d1 = net.day1;
  const isD1 = d1 != null && day === d1;
  // the day's window (CycleRecord.window): signing closes at 19:00 UTC,
  // final at 19:30
  const closeAt = day * DAY + 19 * 3600;
  const finAt = closeAt + 1800;
  const past = day < st.today;
  const noHistory = !historyHeld(st);
  const upcoming = !past && now < finAt;
  const finalThere = !upcoming && noHistory && (!past || net.days.some((x) => x.cycle_day === day));
  const eyebrow = isD1 ? ["The network's first certificate · ", h("span.nw", dayDate(day, true))] : ["Certificate · ", h("span.nw", dayDate(day, true))];
  // What two validators report of the day while this one can't hold its
  // certificate (NetworkView.unheld): one day-one state for Today,
  // Certificate and Network ("Day one isn't
  // signed yet" at 03:47 while 3 had signed and Network said so).
  const said = unheldOf(S, day);
  const hr = heardRing(said);
  const heardN = hr ? hr.accounts : null;
  const signingNow = now >= day * DAY + 900 && now < finAt;
  const base = isD1 && dayOneRule(S, day) ? baseWords(true) : "the TDH";
  let h1, lede;
  if (upcoming && heardN && signingNow) {
    // Agreed once two say Strong, as the meter and Today say (B41).
    h1 = hr.strong ? (isD1 ? tr("Day one is agreed.") : tr("This day is agreed.")) : isD1 ? tr("Day one is being signed.") : tr("This day is being signed.");
    // What they report first, then who says so.
    // Who says so first, in one plain clause ("as two
    // validators this Mac reached report" took two reads).
    // One fact, then what this machine does (lede, 20
    // words); the final time is the record's tag.
    lede = tr`Two validators ${O.this} reached say ${plural(heardN, "identity", "identities")} ${heardN === 1 ? "has" : "have"} signed so far. ${O.This} checks it once it has the history.`;
  } else if (upcoming) {
    h1 = isD1 ? tr("Day one isn't signed yet.") : tr("No certificate for this day yet.");
    lede = tr`Validators sign it from ${hereFrom(day * DAY + 900, now)}.`;
  } else if (finalThere) {
    h1 = isD1 ? tr("The network's first certificate is final.") : tr("This day's certificate is final on the network.");
    lede = `${heardN ? `Two validators ${O.this} reached say ${plural(heardN, "identity", "identities")} signed it. ` : ""}${O.This} shows it once it has the history.`;
  } else {
    h1 = past ? tr("This validator holds no certificate for this day.") : tr("No certificate here yet.");
    lede = past ? tr`${notHeldWhy(S, day)} The network's record has it.` : tr`A certificate appears once validators sign the day's result, from about ${here(day * DAY + 900)}.`;
  }
  // The frame the certificate fills: the keys on the day's list so far,
  // yours at the top, and the record's rows waiting for their figures.
  const frame = upcoming || finalThere;
  let body = null;
  if (frame) {
    // A day final on the network, before this node can weigh it: it can't
    // count that day's roster (its list is the keys sent to it, and two
    // nodes' lists differ), so the figures are what two validators report
    // (NetworkView.unheld).
    const blind = (finalThere || heardN) && !hasWeights(S);
    const sc = blind ? { keys: null } : seatCounts(S);
    const mine = st.keys.length > 0 && authorized(S);
    // The day as a meter (B41), and the record's figures as two validators
    // report them, where they did (heard_keys,
    // heard_roster_keys, heard_weight_ppm).
    const mm = dayMeterModel(S, O, day, { idle: mine ? "authorized" : null });
    const fig = meter(mm);
    const arc = !!hr && hr.weight != null;
    const keysSaid = hr && hr.keys;
    const r = (kk, sub, v, cls) => h("div", { class: `r${cls ? " " + cls : ""}` }, h("span.k", kk, h("small", sub)), h("span.v", v));
    body = h("section.cert",
      h("figure.figure.certfig", fig, meterYou(O, mm), ringCaption(S, mm, O, { how: helpLink("certificate", "strong", tr("What agreed means")) })),
      h("div", h("div.record.partial", h("div.spread.wrapgap.mb6", h("span.label", tr("The record")), h("span.tag.partial", heardN ? tr("Not checked here yet") : finalThere ? tr("Final on the network") : now < closeAt ? tr`Signing until ${here(closeAt)}` : tr`Final at ${here(finAt)}`)),
        h("div.eq", { "data-words": "data" },
          // One count, identities, as a day's own certificate (1
          // Dec); the same sublabels,
          // and one phrase for the base ("the TDH that
          // votes" here, "voted" elsewhere).
          // "which list?".
          r("Identities that signed", heardN != null ? "as two validators report" : isD1 ? "of the identities that sign day one" : "of the identities that signed in the past week", heardN != null ? String(heardN) : "–"),
          r("Their TDH", arc ? `of ${base}, as two validators report` : heardN && hr.strong ? tr`more than ${"2/3"}, as two validators report` : `of ${base}`, arc ? pct(hr.weight) : "–"),
          // One name for the state (agreed, Strong
          // and "a Strong day" on one screen).
          r("To be agreed, a day needs", tr`more than ${"2/3"} of ${base}`, "66.7%", "need")),
        h("p.cap.mt12", keysSaid ? tr`${O.This} checks these figures itself once it has the history.` : finalThere || heardN ? tr`The figures fill in once ${O.this} has checked the history.` : tr("The figures fill in as validators sign.")))));
  }
  return { top: { on: "cert", day }, main: h("main#main", h("div.wrap", backLink(), h("div.pagehead", h("div", h("div.eyebrow1", { "data-answer": "" }, h("span.label", eyebrow)), h("h1.h1.mt10", { "data-answer": "" }, h1), h("p.lede", { "data-answer": "" }, lede))), body)), tab: "cert", title: tr("Certificate") };
}

export function certificate(S, A, day, t) {
  const st = S.status;
  const O = machine(S);
  const det = S.details[day];
  const held = (det && det.record) || recordOf(S, day);
  // A day the node checked forward from its history checkpoint before it
  // has the history (B93): its certificate and header, nothing computed
  // here yet.
  const cc = !(held && held.certificate) ? chainCert(S, day) : null;
  // Such a day is weighed as 6529's signed record of the checkpoint's day
  // has it (AGREE-01: a later day's own roster is never trusted).
  const cpDay = cc ? S.network.newest_agreed_checkpoint : null;
  const rec = cc ? { day, state: "CERTIFIED", window: { opens: day * DAY, closes: day * DAY + 19 * 3600, final_at: day * DAY + 19 * 3600 + 1800, frozen_at: day * DAY + 7 * DAY, late: false }, keys: [], certificate: cc, other_roots: [], header: (S.network && S.network.newest_agreed_header) || null, cycle_root: null, dual_run: null, compare: null } : held;
  if (!rec || !rec.certificate) return certificateAhead(S, O, day);
  const c = mainCert(rec);
  const others = [rec.certificate, ...(rec.other_roots || [])].filter((x) => x && x !== c);
  // The day's one time state, as Today's (dayTime): the tag, the card's
  // look, the verdict and the card to save all follow it (1 Dec).
  const tm = dayTime(S, day, rec, c);
  const final = tm.final;
  const part = !final;
  const k = t == null ? 1 : t;
  const rc = ringCounts(S, c, rec);
  const w = certWeight(c);
  const own = ownKey(rec);
  // The key that signed that day, which after a replacement is not the
  // machine's current one.
  const dayKey = (own && st.keys.find((k) => String(k.key.key_id).toLowerCase() === String(own.key_id).toLowerCase())) || st.keys[0] || null;
  const tag = dayTag(S, day);
  const test = isTest(S);
  const vis = (x) => (k < 1 ? " " + opClass(x) : "");
  // The opening (UI-SPEC §2.5): others' beads fill, the arc grows, then
  // the verdict. One function of t; app.js animates it on open.
  // The ring's line names the base in full: the page's head no longer does.
  // The 6529 chain's tally of this result, where it holds one (0.31.1):
  // then the ring, the verdict and the receipt's Agreement are the
  // chain's, as Today's. Where the chain's tally is of another result, or
  // the page can't match this result with the chain's (chainHolds), the
  // ring is this certificate's own, as this computer sees it, and the
  // verdict says which.
  const cb = chainBar(S, day);
  const holds = chainHolds(S, day, rec, c);
  const onChain = holds === true ? cb : null;
  const mm = dayMeterModel(S, O, day, { rec, tdh: true, ...(onChain ? {} : { chain: false }) });
  const mk = (kk) => meter({ ...mm, t: phase(kk, 0.1, 0.75) });
  const fig = k >= 1 ? ringFig(S, A, mm, { key: "cert" }) : mk(k);
  // The certificate's own roster's accounts (CertificateView.roster_accounts,
  // any day), else the network's for its current day.
  const accounts0 = c.roster_accounts || (S.network && S.network.cycle_day === day ? S.network.accounts : null);
  // as signedCount: a stale list smaller than the signers is no list
  const accounts = accounts0 && accounts0 >= c.signing_accounts ? accounts0 : null;
  const strong = c.level === "STRONG";
  // agreed as the page says it: the chain's, else this certificate's
  // (0.31.1); never agreed while the chain decides the day without it
  const agreedHere = onChain ? onChain.passed : cb || chainPending(S, day) ? false : strong;
  // Each row says its count once, as "5 of 6" on one tabular column, and
  // the sublabel says what the row means ("5 of 5" beside
  // "of the 5 that may sign that day"; ragged unit tails).
  const r = (kk, sub, v, small, cls) => h("div", { class: `r${cls ? " " + cls : ""}` }, h("span.k", kk, sub ? h("small", sub) : null), h("span.v.tnum", v, small ? h("small", small) : null));
  // The verdict and the receipt's Level read the same threshold
  // ("More than half, so far" at 100%).
  const soFarIcon = w > 2 / 3 ? "checkc" : w > 0.5 ? "half" : "ring";
  const soFarWord = levelWord(c, true);
  const dOne = dayOneRule(S, day);
  // never "counted TDH" here (1 Dec); what counts is the How?'s
  const base = dOne ? baseWords(true) : "the TDH";
  // The grade word, then what it means in sentences;
  // the final time once, in the record's tag. Agreed first, B51's level by name, and the levels as a
  // scale ("Strong, which means agreed": why two words?).
  const lvl = levelName(c);
  // Three grades to learn on the open page. The box
  // names agreed and B51's level, and what the levels mean is
  // its How?.
  // The time state is the record's tag; the verdict says only the verdict.
  // The chain's verdict where it holds this result's tally, and that it
  // agreed another where its tally is of another (0.31.1).
  const verdict = onChain
    ? [icon(onChain.passed ? "checkc" : onChain.lead / onChain.w > 0.5 ? "half" : "ring"), h("div", h("b", DAY_CARD.verdictOnChain(onChain.passed)),
      howBox(DAY_CARD.onChainHow(onChain.passed, share(onChain.lead / onChain.w)), "certificate", "strong"))]
    : cb && holds === false ? [icon("ring"), h("div", h("b", DAY_CARD.verdictOther(cb.passed)),
      howBox(DAY_CARD.otherHow(SEEN), "certificate", "strong"))]
    // the page can't match this result with the chain's: this computer
    // has no result of its own, or one whose dayRoot isn't the tally's
    : cb ? [icon("ring"), h("div", h("b", DAY_CARD.verdictDay(cb.passed)),
      howBox(noOwnDay(S, day, rec) ? DAY_CARD.noOwnHow(O.This, SEEN) : DAY_CARD.cantMatchHow(cb.passed, SEEN), "certificate", "strong"))]
      // the chain decides the day and holds no signature of it yet
      : chainPending(S, day) ? [icon("ring"), h("div", h("b", DAY_CARD.verdictPending),
        howBox(DAY_CARD.pendingHow(SEEN), "certificate", "strong"))]
      : part
        ? [icon(soFarIcon), h("div", h("b", soFarWord), howBox(soFarWords(c, dOne), "certificate", "strong"))]
        : [icon(strong ? "checkc" : c.level === "MAJORITY" ? "half" : "ring"), h("div", h("b", `${strong ? "Agreed" : tr("Not agreed")}${lvl ? ` · ${lvl}` : ""}`),
          howBox(levelHow(dOne), "certificate", "strong", tr`What ${lvl || "the level"} means`))];
  // The node's record lists its own result's certificate first
  // (driver.rs: own, else the heaviest), and its keys' in_certificate is
  // about that one; the page heads the heaviest. On a day with two results
  // the key is in the other one ("Your key is in it"
  // over the result it didn't sign).
  const sameRoot = (a, b) => !!a && !!b && String(a).toLowerCase() === String(b).toLowerCase();
  const ownCert = rec.certificate;
  const inOwn = !!(own && own.in_certificate);
  const ownIn = inOwn && (sameRoot(ownCert && ownCert.cycle_root, c.cycle_root) || (!others.length));
  const ownOther = inOwn && !ownIn;
  // where the certificate shown doesn't hold the key's signature: what the
  // key did, as the ring says it
  const kp = keyAgainst(rec, c);
  const kw = ownSignedWords(kp, final);
  // The holder's part, one line under the count, as Today's (yourPart); a
  // key that signed the other result says that in the same line.
  // Where the 6529 chain holds the day's tally and this result can be
  // its, the chain's read says it (yourPart); of a result that isn't the
  // chain's, the certificate's line, never the chain's.
  const signedOther = ownOther || kp === "SIGNED_OTHER" ? { ok: false, line: DAY_CARD.signedOther(O.This) } : null;
  const yp = cb && holds !== false ? yourPart(S, day, rec, c, O) || signedOther : signedOther || yourPart(S, day, rec, c, O, { chain: false });
  const record_ = h("div", { class: `record ${part ? "partial" : "final"}` },
    h("div.spread.wrapgap.mb6", h("span.label", tr("The record")), tm.word ? h(`span.tag.${tm.final ? "final" : "partial"}`, tm.word) : null),
    // The day is an identity: its name and picture head the record.
    h("div.dayname", rosetteSvg(c.cycle_root, 40), h("div", h("b", rootName(c.cycle_root)), h("span.cap", short(c.cycle_root)))),
    // The record's first row: your key, with its code and stripes
    // (a small line above the figures read as metadata).
    // The headline says whose key is in it, and the
    // receipt's Your keys row which key, so no row here repeats it.
    // The record's figures, rows of data (docs/ui-words.md: counted apart).
    h("div.eq", { "aria-live": "polite", "data-words": "data" },
      // One count, identities, as Today's (1 Dec: 54, 50 and 56 of
      // 63 on two pages); the validators' count is under Details.
      // "which list?".
      // This computer's own list, said so (0.31.1: "of 100" where the 6529
      // chain lists 298).
      r("Identities that signed", accounts ? (cc ? `of the identities in 6529's signed record of ${dayDate(cpDay)}` : dOne ? "of the identities that signed day one" : `of the identities ${SEEN}`) : "each identity's keys count once", accounts ? `${c.signing_accounts} of ${accounts}` : String(c.signing_accounts)),
      // Both bases on the row the percentage is on (the
      // share of all TDH sat in the folded receipt, and the 76.4% looked
      // like it oversold).
      // Why the share of all TDH is small (is 16% enough
      // to call a day agreed?).
      // "is 17% enough?": why it's small. ("Nothing
      // uses it yet" is gone: the 6529 chain weighs its votes by it.)
      // "only 17% agreed and it's Agreed?" from all
      // five. The row's base only; the share of all TDH, once, with why it
      // is small, is in the receipt.
      // In TDH, its share under it (9 Nov 2026: "this page of all
      // pages ... show TDH"), short as the page's headers write TDH.
      // the TDH of the identities counted above, of what this computer
      // sees; where the 6529 chain holds this result's tally, the chain's
      // TDH and its bar instead, as the ring draws them (0.31.1: 131.6M of
      // 144.4M and 96.3M needed beside the chain's 449.47M, 421.93M needed)
      onChain ? r("TDH signed on the 6529 chain", null, `${tdhShort(onChain.lead)} of ${tdhShort(onChain.w)}`, pct(onChain.lead / onChain.w), "tdh")
        : r("Their TDH", dOne ? `of ${base}` : cc ? null : `of the TDH ${SEEN}`, `${tdhShort(c.signed_weight)} of ${tdhShort(c.w)}`, pct(w), "tdh"),
      // One name for the state.
      onChain ? r("To be agreed, a day needs", tr`more than ${"2/3"} of that TDH`, tdhShort(onChain.needed), "66.7%", "need tdh")
        : r("To be agreed, a day needs", cc || dOne ? tr`more than ${"2/3"} of that TDH` : tr`more than ${"2/3"} of what ${SEEN}`, tdhShort(tdhNeeded(c.w)), "66.7%", "need tdh")),
    h("div", { id: "verdict", class: `verdict${part || !agreedHere ? " sofar" : ""}${vis(phase(k, 0.75, 0.95))}` }, verdict),
    h("ul.list.mt16",
      c.verified_here ? h("li", icon("checkc", "g ok"), h("span", h("b", tr`Checked on ${O.this}.`), tr(" Every signature matches a key a wallet of its identity authorized."))) : null,
      // Checked through each day's signers from the checkpoint; the day's
      // TDH itself once the history is here (B93).
      cc ? h("li", icon("ring", "g dim"), h("span", h("b", tr("Not computed here yet.")), tr` ${O.This} computes days itself once it has the history.`)) : null,
      // The seal, in words, on the page (hidden in the receipt).
      rec.cycle_root && rec.dual_run && rec.dual_run.outcome === "AGREED" && String(rec.cycle_root).toLowerCase() === String(c.cycle_root).toLowerCase()
        ? h("li", icon("checkc", "g ok"), h("span", h("b", tr`Same result on ${O.this},`), tr(" from two separately written programs."))) : null,
      loneOwn(rec) ? h("li.lone", icon("ring", "g dim"), h("span", h("b", tr`Only ${O.this}'s signature so far.`), tr(" Waiting to hear the others.")))
        // said once: the holder's line above says it where there is one
        : !yp && own && !own.in_certificate && countable(recordCtx(S), day, own) ? h("li", icon("ring", "g dim"), h("span", h("b", kw.head), ` ${kw.line}`)) : null),
    // The card under the record, after what it says (the
    // pill sat between the verdict and the two check lines).
    // The card is the network's final certificate's (card() waits for
    // it), so the button waits for it too, whatever the tag says.
    isFinal(c) && ownIn ? h("div.btns.mt16", btn(tr("Save the card"), { href: `/card/${day}`, cls: "btn-sm btn-primary", icon: "down" })) : null);
  const hd = rec.header;
  const flags = (c.flags || []).filter((f) => f !== "FINAL");
  const copyBtn = h("button.copy", { type: "button", onclick: async (e) => { const ok = await copyText(c.cycle_root); e.currentTarget.lastChild.textContent = ok ? tr("Copied") : tr("Select and copy"); } }, icon("copy", ""), h("span", tr("Copy")));
  // A row that holds several facts lists them, one a line (rc.18:
  // the rows "can support bullets, clearer language"); one fact stays a
  // line of its own.
  const dl = (rows) => h("dl.rec", rows.filter(Boolean).map(([a, b]) => {
    const v = Array.isArray(b) ? b.filter(Boolean) : b;
    return [h("dt", a), h("dd", Array.isArray(v) ? (v.length > 1 ? h("ul.recl", v.map((x) => h("li", x))) : v[0]) : v)];
  }));
  // The receipt is evidence for whoever wants it, folded under one line
  // so the page reads record, verdict, what it shows.
  // On a day this machine signed another result, the agreed result and
  // its own one row each, each named (whose result,
  // and whose receipt?).
  const mineOther = ownOther && rec.cycle_root && !sameRoot(rec.cycle_root, c.cycle_root) ? rec.cycle_root : null;
  const rootRow = (root, label, copy) => h("div.rootline", rosetteSvg(root, 64), h("div", label ? h("span.label", label) : null, h("div.nm", rootName(root)), h("div.hashrow", h("span.hash", short(root, 8, 8)), copy || null)));
  const receipt = h("details.record.receipt2.mt20", { "data-key": "receipt2" }, h("summary", h("span.label", tr("Details")), icon("arrow", "g")),
    rootRow(c.cycle_root, mineOther ? (agreedHere ? "The agreed result" : "The most-signed result") : null, copyBtn),
    mineOther ? rootRow(mineOther, `${O.This}'s result`) : null,
    seal(rec.cycle_root || c.cycle_root, { netRoot: c.cycle_root }),
    dl([
      // The network's own day count ("day
      // 20,771" on a network two weeks old; "the network's day 14" beside
      // Settings' day numbers).
      [tr("Day"), [`${dayDate(day, true)}${networkFirstDay(S) != null && day >= networkFirstDay(S) ? `, day ${fmt(day - networkFirstDay(S) + 1)} of the network` : ""}.`, hd ? tr`Its TDH counts Ethereum up to block ${fmt(hd.cutoff_number)}.` : null]],
      // Which total is which (two totals, no word on
      // which is which): this one is the TDH that voted; all TDH is named
      // once, under What they computed.
      [tr("Signed TDH"), tr`${fmt(c.signed_weight)} of the ${fmt(c.w)} ${dOne ? "TDH that took part" : "TDH"} (${pct(w)})`],
      // The share of all TDH once. "Nothing uses the
      // result yet" went with rc.18's copy sweep: the 6529 chain uses it.
      [tr("Identities"), accounts ? [tr`${c.signing_accounts} of ${accounts} signed.`, cc ? tr`They are the identities in 6529's signed record of ${dayDate(cpDay)}.` : dOne ? tr("On day one only the identities that sign take part.") : tr("Only identities that signed in the past week count."), c.network_tdh && countsBurns(S, day) ? tr`Those ${accounts} hold ${pct(c.raw_registered_tdh / c.network_tdh)} of all TDH.` : null] : `${c.signing_accounts}`],
      [NET_KEYS, tr`${rc.k} of ${rc.n}`],
      // the verdict's source, the chain's where it holds this result's
      // tally (0.31.1)
      [tr("Agreement"), onChain ? (onChain.passed ? DAY_CARD.agreementOnChain : [DAY_CARD.agreementSoFar(share(onChain.lead / onChain.w)), tm.word ? `${tm.word}.` : null])
        : cb && holds === false ? (cb.passed ? DAY_CARD.agreedOther : DAY_CARD.leadsOther)
          : cb ? (cb.passed ? DAY_CARD.agreedDay : DAY_CARD.notAgreedDay)
          : chainPending(S, day) ? DAY_CARD.agreementPending
          : !tm.final ? [`${levelWord(c, true)}.`, tm.word ? `${tm.word}.` : null] : strong ? [tr("Agreed, at the level called Strong."), tr`More than ${"2/3"} of ${base} signed it.`] : lvl ? tr`Not agreed, at the level called ${lvl}.` : tr("Not agreed.")],
      // The same test as the record's first row ("in it"
      // under "Your key signed the other result").
      dayKey ? [tr("Your keys"), `${keyCode(dayKey.key.pubkey)} · ${O.device} · ${ownIn ? "in it" : ownOther ? "signed another result" : loneOwn(rec) ? "the only signature so far" : kw.row || "not in it"}`] : null,
      // How they read Ethereum is Network's ("what is a
      // node, and should I care?"). The day's TDH, then the day each
      // account counts by (two days on one receipt).
      // A day whose total leaves the burn addresses out (before signed TDH
      // started, or on a network with one chain) names no total: the
      // rule is one TDH (countsBurns).
      hd ? [tr("What they computed"), !countsBurns(S, day) ? `${dayDate(day)}'s TDH, across ${fmt(hd.identity_count)} identities.` : `${dayDate(day)}'s TDH, ${fmt(hd.total_tdh)}, across ${fmt(hd.identity_count)} identities.`] : null,
      // The receipt's labels in a holder's words (Weights,
      // Cap, Flags, Rule and Level).
      [tr("How each identity counts"), cc ? [tr`By its weight in 6529's signed record of ${dayDate(cpDay)}.`, tr`Once ${O.this} has the history, it works out each day's weights itself.`] : dOne ? tr("By its TDH on day one itself, which had no day before.") : tr`By its TDH on ${dayDate(day - 1)}, the day before.`],
      // Why two accounts have no limit, and that everyone else has one, in
      // D148's, D150's and D96-D97's plain words ("the
      // network as a whole owns them" was nobody readers knew, the 6529
      // Holdings accounts came from nowhere, and the limit counts the
      // accounts that take part, P53 §6.3).
      // D149: 6529 holds the keys that sign for the network's two accounts,
      // so never "no person does".
      // "6529 has a thumb on the scale", and "limit the
      // network against itself" a slogan nobody understood; "the network"
      // there is the 6529 Network (D148), where every other line means the
      // validators'.
      // Below six accounts no limit applies (CAP_INACTIVE), said where it
      // does, a test network's day included (its other words are mainnet's).
      (c.flags || []).includes("CAP_INACTIVE") && test ? [tr("Limit per identity"), tr("No limit applies below six identities.")] : null,
      // One fact a line (rc.18): the
      // rule, the two accounts with none, 6529 Holdings' shared one.
      !test ? [tr("Limit per identity"), [
        (c.flags || []).includes("CAP_INACTIVE") ? tr("No limit applies below six identities.") : null,
        "Once six or more identities take part, no identity counts for more than 19.99% of the TDH.",
        tr("No limit for 6529Research and the 6529 Network Museum. They hold the 6529 Network's own collection."),
        "6529 Holdings, 6529's own collecting identities, are under one control, so they share one 19.99% limit."]] : null,
      [tr("Also"), [!tm.final ? tr("The day isn't final yet.") : tr("The day is final."), others.length ? (others.length === 1 ? tr("Another result was also signed.") : tr`${others.length} other results were also signed.`) : tr("Nobody signed a second result."), c.excluded_accounts ? tr`${plural(c.excluded_accounts, "identity", "identities")} ${c.excluded_accounts === 1 ? "is" : "are"} excluded.` : tr("No identity is excluded.")]],
      // "has my TDH changed?" (D137: 6529.io's name for
      // its current rules).
      // rc.9: the rules themselves, on How TDH is computed (/help/tdh,
      // its own page, so a plain link).
      hd ? [tr("Rules"), h("a", { href: "/help/tdh" }, "TDH v1.4")] : null,
    ]));
  // No "Split" tag, which read as part of the name, and no "weight".
  // This machine's own result tagged as such, and its signature on it said
  // to be no fault ("was my Mac wrong?", and which name
  // is mine).
  const otherBlocks = others.map((o) => {
    const mineHere = sameRoot(o.cycle_root, rec.cycle_root) && !!(own && own.outcome === "SIGNED");
    return h("div.record.partial.mt20", h("div.spread.wrapgap.mb6", h("span.label", tr("Another result")), mineHere ? h("span.tag.you", tr("your result")) : null),
      h("div.rootline", rosetteSvg(o.cycle_root, 48), h("div", h("div.nm", rootName(o.cycle_root)), h("span.hash", short(o.cycle_root, 8, 8)))),
      h("p.small.dim", tr`${plural(o.signing_accounts, "identity", "identities")} signed it, ${pct(certWeight(o))} of TDH${mineHere ? `, ${O.this} among them` : ""}.${mineHere ? tr(" Signing a result the others didn't sign is never a fault, and you don't need to do anything.") : ""}`));
  });
  // A second result is under Details, after the receipt's rows
  // (1 Dec: "See both results" only inside Details).
  for (const b of otherBlocks) receipt.appendChild(b);
  // Check it yourself, as the CLI does it (a "DIR"
  // placeholder, a command that left out --roster and --grants, and flags
  // broken across lines): export on the validator, then the exact command
  // `validator cert export` prints, then --full beside the data. Each
  // command breaks only between its words (lib.js cmd).
  // Named by its date ("why 20771 on day 14?");
  // validator verify cert takes any file name.
  const file = `certificate-${isoDate(day)}.ce`;
  // What a certificate is worth, in one line ("then
  // what is it for?", and two lists that undercut the page).
  // What a certificate proves sits at the end of the lede (14 Nov:
  // a fold alone on a line under the record).
  const proves = howBox(tr("It shows which keys signed and how much TDH they hold. It can't prove the result right. When many holders' computers agree, a mistake is unlikely."), "proofs", null, tr("What a certificate proves"));
  const check = [
    // Folded, both files inside, as one list of download rows (two buttons in the way of readers who will never use them: a file type nobody knows, open on the page).
    h("details.record.receipt2.checkself.mt20", { "data-key": "checkself" }, h("summary", h("span.label", tr("For terminal users")), icon("arrow", "g")),
      h("p.small", tr("Anyone with the validator program can check every signature in this certificate, offline. The terminal commands for this day are in "),
        // The commands live in one place ("it should be clear when
        // and how you do the normal ux vs cli"), for this day.
        h("a", { href: "/settings#advanced", "data-nav": "", onclick: () => { S.certDay = day; } }, tr("Settings, under Advanced")), ". ", helpLink("certificate", "check", tr("What the check covers"))),
      h("ul.list.tight.dlrows.mt12",
        h("li", icon("down", "g"), fileLink(S, A, `/api/v1/certificates/${day}?format=ce`, file, "The certificate file"), h("span.cap", ` ${file}, for the terminal check`)),
        h("li", icon("down", "g"), fileLink(S, A, `/api/v1/cycles/${day}`, `day-${isoDate(day)}.json`, "The day's figures"), h("span.cap", tr(" for spreadsheets and programs")))))];
  // 1 Dec: the page heads as Today does, the day's verdict, then
  // the one count, then the holder's part in one line (yourPart); a day
  // this computer signed another result says that in the same line.
  // As Today's (dayHeadline, 0.31.1): the 6529 chain's where it decides
  // the day.
  const head = dayHeadline(S, day, c, tm);
  // Where the 6529 chain holds the day's tally, its verdict on this
  // result, never the count of who signed (the receipt keeps that).
  const sub = !cb ? signedCount(S, c, { sofar: !tm.final })
    : holds === true ? chainVerdict(S, day)
      : holds === false ? (cb.passed ? DAY_CARD.agreedOther : DAY_CARD.leadsOther)
        : cb.passed ? DAY_CARD.agreedDay : DAY_CARD.notAgreedDay;
  const note = splitNote(S, day, rec, c);
  const behind = catchingUpLine(S, day, O);
  const main = h("main#main.anim", { tabindex: "-1" }, h("div.wrap", backLink(),
    h("div.pagehead", h("div", h("div.eyebrow1", { "data-answer": "" }, h("span.label", day === networkFirstDay(S) ? [tr("The network's first certificate · "), h("span.nw", dayDate(day, true))] : [tr("Certificate · "), h("span.nw", dayDate(day, true))]), tag), h("h1.h1.mt10", { "data-answer": "" }, head), h("p.lede", { "data-answer": "" }, sub, proves),
      yp ? h("p.signedline.yourpart", { "data-answer": "" }, icon(yp.ok ? "checkc" : "ring", yp.ok ? "g" : "g dim"), h("span", yp.line)) : null,
      // the second result, in the same small line as Today's (splitNote):
      // the chain's always, this computer's own where its part doesn't
      // say it already
      note && (cb || !(ownOther || kp === "SIGNED_OTHER")) ? h("p.cap.mt12.switchnote.splitnote", icon("info", "g dim"), h("span", note)) : null,
      behind ? h("p.cap.mt12.switchnote.chainbehind", icon("clock", "g dim"), h("span", behind)) : null)),
    h("section.cert",
      h("figure.figure.certfig", fig, meterYou(O, mm), ringCaption(S, mm, O, { how: helpLink("certificate", "strong", tr("What agreed means")) }), ringFoot(fig)),
      h("div", record_, check, receipt))));
  const frame = (kk) => ({ fig: mk(kk), verdict: phase(kk, 0.75, 0.95) });
  // tab "cert": the phone's tab bar, which hasn't the Certificate, marks
  // none of its tabs (10 Nov: it marked Today)
  return { top: { on: "cert", day }, main, tab: "cert", title: tr("Certificate"), motion: t == null ? "cert" : null, frame, day };
}

// ---------------------------------------------------------------- the first certificate with you in it (§5.7)
// The moment fires once, for the first final certificate with this key in
// it, whichever day the holder first opens the page (it showed
// only between 20:30 and midnight of that day).
export function momentDay(S) {
  const R = record(S);
  if (R.certs < 1 || R.certs > 2 || R.firstCert == null) return null;
  // Seen once, on any browser: the node keeps the day (the session's
  // moment_seen), this browser too (a phone or a second
  // browser showed it again).
  if (store("validator.moment")) return null;
  if (S.session && S.session.moment_seen != null && S.session.moment_seen >= R.firstCert) return null;
  const st = S.status;
  // The evening it happens, or the next day until that day's own signature
  // (left open, it hid the next day's signing all day).
  if (st.today === R.firstCert) return R.firstCert;
  if (st.today === R.firstCert + 1) {
    const o = ownKey(recordOf(S, st.today));
    return o && o.outcome === "SIGNED" ? null : R.firstCert;
  }
  return null;
}

export function firstCertificate(S, A, day) {
  const st = S.status;
  const O = machine(S);
  const rec = recordOf(S, day == null ? st.today : day);
  const c = mainCert(rec);
  const w = certWeight(c);
  const rc = ringCounts(S, c, rec);
  // The network's first certificate only when this day is the network's
  // day one, never this node's own earliest (
  // a late joiner was told its first day was day one).
  const founding = networkFirstDay(S) === rec.day;
  const when = rec.day === st.today ? tr("Today") : `On ${dayDate(rec.day)}`;
  const fig = dayMeter(S, O, rec.day, { rec, size: 480, phone: 296, youWord: tr("first signature"), A, key: "first" });
  const seen = () => {
    store("validator.moment", String(rec.day));
    if (A && A.momentSeen) A.momentSeen(rec.day);
  };
  const text = h("div.mtext",
    // The label first, then its status tag, as on every other screen.
    h("div.eyebrow", { "data-answer": "" }, h("span.label", founding ? tr("The network's first certificate") : tr("Your first certificate")), h("span.tag.final", tr("Final")), isTest(S) ? null : exampleTag(S, rec.day)),
    // The day and the holder's part in it, in 8 words (two
    // jargon words in the joy line: 11 words).
    h("h1.display-xl", { "data-answer": "" }, tr`${dayDate(rec.day)} is final, with your signature.`),
    // The count once, with the network's day where it is one, and the share of the base; day one had no day before,
    // so all of it (P53 §6.2).
    h("p.lede", { "data-answer": "" }, rich(`${founding ? "On day one of the network, " : networkFirstDay(S) != null && rec.day > networkFirstDay(S) ? `On day ${rec.day - networkFirstDay(S) + 1} of the network, ` : `${when} `}**${plural(c.signing_accounts, "identity", "identities")}** signed the same result, and yours is one of them.`)),
    h("div.btns", { "data-answer": "" }, btn(tr("Save the card"), { href: `/card/${rec.day}`, icon: "down", on: seen }), btn(tr("Go to Today"), { cls: "btn-ghost", arrow: true, on: () => { seen(); window.dispatchEvent(new Event("validator:rerender")); } })),
    // Is the card lost if I close it? "this page
    // shows once" read as losing it.
    h("p.cap.mt22", tr("You can see this day again on its certificate, and save the card there. The card leaves out your TDH, your wallets and where you are.")));
  const main = h("main#main", h("div.moment", h("div.in",
    // The bead's words on a phone too.
    // The day's picture beside its name (the
    // page named the picture and never showed it).
    h("div.fig", fig, meterYou(O, dayMeterModel(S, O, rec.day, { rec, youWord: tr("first signature") })), h("p.figcap", rosetteSvg(c.cycle_root, 28), h("span", tr`${dayDate(rec.day)} · Final · `, h("b", rootName(c.cycle_root)))), ringFoot(fig)),
    text)));
  return { top: { plain: true, clock: true }, main, foot: false, title: tr("Your first certificate"), stripAfter: true };
}

// The moment, kept as Today's first card until the holder dismisses it,
// once its full screen has yielded to the next day (a
// holder who opened the page on Tuesday morning never saw it).
// Only until the next final certificate, and only beside a calm
// day (it sat above "Held back today.", "Signing is
// paused.", "No vote today" and "You've stopped validating" for days).
const MOMENT_CALM = ["waiting", "computingearlier", "computing", "sending", "sent", "window", "final", "finalwithout"];
export function momentCard(S, A, state) {
  if (state != null && !MOMENT_CALM.includes(state)) return null;
  const R = record(S);
  if (R.firstCert == null || R.certs < 1 || momentDay(S) != null) return null;
  if (store("validator.moment")) return null;
  if (S.session && S.session.moment_seen != null && S.session.moment_seen >= R.firstCert) return null;
  const st = S.status;
  if (st.today > R.firstCert + 7) return null;
  const later = netFacts(S).days.some((x) => x.cycle_day > R.firstCert && finalNow(S, x));
  if (later) return null;
  const rec = recordOf(S, R.firstCert);
  const c = rec && mainCert(rec);
  if (!c) return null;
  const founding = networkFirstDay(S) === R.firstCert;
  const seen = () => {
    store("validator.moment", String(R.firstCert));
    if (A && A.momentSeen) A.momentSeen(R.firstCert);
  };
  return h("div.card.tight.momentcard.mb24", h("div.row", rosetteSvg(c.cycle_root, 40), h("div",
      h("b", tr`Your first certificate, for ${dayDate(R.firstCert)}, is final.`),
      h("p.small.dim", `${founding ? tr("It is the network's first certificate. ") : ""}${plural(c.signing_accounts, "identity", "identities")} signed it, and yours is one of them.`))),
    h("div.btns.mt12", btn(tr("See the card"), { href: `/card/${R.firstCert}`, cls: "btn-sm btn-ghost", icon: "down", on: seen }),
      h("button.btn.btn-sm.btn-quiet", { type: "button", onclick: () => { seen(); window.dispatchEvent(new Event("validator:rerender")); } }, tr("Dismiss"))));
}

// ---------------------------------------------------------------- the card (§5.7)
export function card(S, A, day) {
  const st = S.status;
  const det = S.details[day];
  const rec = (det && det.record) || recordOf(S, day);
  const c = rec && mainCert(rec);
  const own = ownKey(rec);
  if (!c || !isFinal(c) || !own || !own.in_certificate) {
    const after = rec ? here(rec.window.final_at) : here(day * DAY + 19 * 3600 + 1800);
    // "so a post can't show when this Mac signed" made
    // readers feel watched.
    return { top: { on: "cert" }, main: h("main#main", h("div.sheetwrap.top", h("div.sheet", h("span.label", tr("The day's card")), h("h1.h1", own && own.outcome === "NOT_SIGNED" ? tr("No card for this day.") : tr`The card comes after ${after}.`), h("p.lede.lede-s", tr`It shows a final certificate with your signature in it. The card appears once the day is final, at ${after}.`), btn(tr("Back to Today"), { href: "/", arrow: true })))), tab: "", title: tr("Card") };
  }
  const test = isTest(S);
  const rc = ringCounts(S, c, rec);
  const fig = dayMeter(S, machine(S), day, { rec, size: 380, phone: 270, labels: false, plainYou: true });
  const strongDay = c.level === "STRONG";
  // Two sentences, the base named in full (a garden path): four centred lines were the card's weakest part. Day
  // one had no day before, and only the accounts that signed took part
  // (P53 §6.2).
  // The fixed phrase means nothing to a holder's
  // followers; what the computers did, in a sentence anyone can read.
  const n = c.signing_accounts;
  // "29 or 38 computers?" beside "one of 38 keys from
  // 29 accounts": the holders counted, their computers not.
  const whose = n === 1 ? "The computer of 1 holder" : `The computers of ${fmt(n)} holders`;
  const from = test ? "a recorded test history" : "Ethereum";
  const sentence = tr`${day === networkFirstDay(S) ? `On day one, ${whose.charAt(0).toLowerCase()}${whose.slice(1)}` : whose} worked out everyone's TDH from ${from} and ${strongDay ? (n === 1 ? "signed the result, and the day is agreed" : "agreed on one result") : tr`signed one result, short of the ${"2/3"} a day needs to be agreed`}.`;
  // "Late Quilt" read as an NFT the holder owns: whose
  // result it is, over its name.
  const nick = `${dayDate(day)}'s result, nicknamed`;
  // On a test network the card says so inside its own frame, so a
  // screenshot or the saved image carries it.
  // Day one's card says what it is, in the statement itself
  // (seven text levels; the founding line merged into it).
  const dayOne = day === networkFirstDay(S);
  const iheld = test ? (dayOne ? `I helped check day one of the test network “${testName(S)}”, one of ${plural(c.signing_accounts, "identity", "identities")}.` : `I helped check a practice day on the test network “${testName(S)}”.`)
    // The date is the card's own header ("on 6529 on this
    // day" left "day." alone on the image's last line).
    : dayOne ? `I helped check everyone's TDH on 6529 on the network's first day, one of ${plural(c.signing_accounts, "identity", "identities")}.` : "I helped check everyone's TDH on 6529.";
  const sheet = h("div.sheet.sharecard", { id: "sharecard" },
    h("div.spread.mb22", h("span.brandrow", h("img.glyph", { src: "/assets/glyph-6529.svg", alt: "" }), h("b", "6529 Validator")), h("span.label", dayDate(day, true))),
    test ? h("p.practice.mb16", h("span.tag.test", tr`Practice · test network “${testName(S)}”`)) : null,
    h("div.cardfig", fig),
    // The day's picture over its name: the most shareable thing the app
    // has. No code on a picture people post: the name
    // stands for it.
    h("div.cardpic.mt24", rosetteSvg(c.cycle_root, 64)),
    h("p.cap.cardnick.mt8", nick),
    h("h2.h1", rootName(c.cycle_root)),
    h("p.iheld", { "data-answer": "" }, iheld),
    h("p.small", sentence),
    // No version code on a picture people post; keys
    // beside accounts (38 keys beside 29 accounts).
    h("p.small.mt12.cardfoot", cardFoot(rc.k, c.signing_accounts)));
  // The file named by the day's date ("6529-shield-20771"
  // named a word and a number the holder never met).
  const fileName = `6529-validator-${new Date(day * DAY * 1000).toISOString().slice(0, 10)}.png`;
  const save = async () => {
    const png = await cardPng(sheet, { day, nick, name: rootName(c.cycle_root), sentence, iheld, root: c.cycle_root, pic: true, keys: rc.k, accounts: c.signing_accounts, chain: st.network.chain_id, release: runningVersion(S), mine: machine(S).this, test: test ? testName(S) : null, dayOne: null });
    saveCard(S, A, png, fileName);
  };
  const main = h("main#main", h("div.sheetwrap.top", h("div.cardwrap",
    sheet,
    // It copies the words, and says so.
    h("div.btns.pair2.mt24", btn(tr("Save as image"), { icon: "down", on: save }), btn(tr("Copy the words"), { cls: "btn-ghost", icon: "copy", on: async () => { const ok = await copyText(`${test ? `Practice, test network “${testName(S)}”: ` : ""}I helped check everyone's TDH on 6529 on ${dayDate(day, true)}. The day's result is nicknamed ${rootName(c.cycle_root)}. ${sentence}`); A.flash(ok ? tr("Copied the card's words.") : tr("Copy didn't work here. Select the words instead."), !ok); } })),
    // Nobody asked why a post would show when this Mac
    // signed: "posts nothing" said what doesn't happen.
    // "can I change the words?".
    h("p.cap.center.mt12", tr`The card stays on ${machine(S).this} until you post it. You can change the words before you post.`))));
  return { top: { on: "cert" }, main, tab: "", title: tr("Card") };
}

// The saved card's layout, measured before anything is drawn: every line
// of text first, from the name down to the footer's bottom margin, then
// the shield in the room left above them, so no line can land on another
// (the hash line was drawn over the sentence's
// last line). measure(text, font) gives a width in pixels.
// The day's picture on the saved card, in pixels.
export const CARD_PIC = 64;
// The card's last line: this key among the keys that signed, and the
// accounts behind them ("one of 38" beside 29 accounts).
export function cardFoot(keys, accounts) {
  if (keys === 1) return "Signed by my key, the only key that signed";
  return accounts && accounts !== keys ? `Signed by my key, one of ${keys} keys from ${plural(accounts, "identity", "identities")}` : `Signed by my key, one of ${keys} keys`;
}
export const CARD_FONTS = {
  nick: "500 26px Montserrat, sans-serif",
  name: "600 64px Montserrat, sans-serif", iheld: "600 36px Montserrat, sans-serif", dayOne: "600 26px Montserrat, sans-serif",
  sentence: "400 27px Montserrat, sans-serif", hash: "400 24px 'Validator Mono', monospace", foot: "400 22px Montserrat, sans-serif",
};
export function cardLayout(measure, o, W = 1080, H = 1350) {
  const MAX = 900, TOP = 130, BOTTOM = 56;
  const wrapIn = (text, font) => {
    const out = [];
    let line = "";
    for (const wd of String(text).split(" ")) {
      const next = line ? `${line} ${wd}` : wd;
      if (line && measure(next, font) > MAX) { out.push(line); line = wd; } else line = next;
    }
    if (line) out.push(line);
    return out;
  };
  // [kind, lines, gap before the first baseline, line height]
  // o.pic: room for the day's picture over the name.
  const blocks = [
    // Whose result the name is, over it.
    o.nick ? ["nick", [o.nick], o.pic ? 52 + CARD_PIC + 12 : 52, 34] : null,
    ["name", [o.name], o.nick ? 70 : o.pic ? 60 + CARD_PIC + 20 : 60, 76],
    ["iheld", wrapIn(o.iheld, CARD_FONTS.iheld), 66, 46],
    o.dayOne ? ["dayOne", wrapIn(o.dayOne, CARD_FONTS.dayOne), 50, 34] : null,
    ["sentence", wrapIn(o.sentence, CARD_FONTS.sentence), 54, 40],
    // The root, the day and the network on one line (five
    // small footer lines diluted the sentence).
    // Two deliberate lines, never a separator left at a line's end.
    ["foot", wrapIn(cardFoot(o.keys, o.accounts), CARD_FONTS.foot), 58, 30],
  ].filter(Boolean);
  let height = 0;
  for (const [, ls, gap, lh] of blocks) height += gap + lh * (ls.length - 1);
  height += BOTTOM;
  // The shield takes what the words leave, never more than 760 px.
  const size = Math.max(360, Math.min(760, H - TOP - 40 - height));
  const lines = [];
  let y = TOP + size + 40;
  for (const [kind, ls, gap, lh] of blocks) {
    ls.forEach((text, i) => { y += i ? lh : gap; lines.push({ kind, text, y, font: CARD_FONTS[kind], lh }); });
  }
  return { top: TOP, size, lines, bottom: y + BOTTOM };
}

// The card as a PNG made on this machine: the shield's SVG with its
// colours resolved, drawn on a canvas with the words (CSP: img-src data:).
// Saves the card's PNG (a Blob) as a file through a blob: URL of the
// page's own origin, as grant.json is saved: the app's window lets the
// page save only its own blob: files (crates/app window.rs may_save; rc.10,
// a tester: a data: URL saved nothing there while the page said Saved).
// In the app's window it lands in the Downloads folder, said so; a browser
// may ask where, so only the name.
export function saveCard(S, A, png, fileName) {
  if (!png) { A.flash(tr("The image couldn't be made in this browser. Copy the words instead."), true); return; }
  saveBlob(S, A, png, fileName);
}
// A file of the page's own, saved through a blob: URL of its origin (the
// only kind the app's window saves), the name said, and where in the app.
// An app that says how its saves end (lib.js appSaysSaves, rc.10): Saving
// first, then Saved with the name it got ("… (2).png"), or not saved and
// what to do; nothing said Saved before it was.
export function saveBlob(S, A, blob, fileName) {
  const url = URL.createObjectURL(blob);
  const a = h("a", { href: url, download: fileName });
  document.body.appendChild(a);
  a.click();
  a.remove();
  if (appSaysSaves(S)) {
    A.flash(saveWords("saving", fileName));
    whenAppSaved((ok, name) => {
      URL.revokeObjectURL(url);
      A.flash(saveWords(ok ? "saved" : "failed", name || fileName, machine(S).os), !ok);
    }, url);
    return;
  }
  window.setTimeout(() => URL.revokeObjectURL(url), 10000);
  // Say it happened (no sign anything was saved).
  A.flash(S.session && S.session.app ? saveWords("saved", fileName) : tr`Saved as ${fileName}.`);
}
// A save in the app's window, said (rc.10): under way, done, or not done
// and what to do. macOS asks once before an app may save in Downloads;
// after Don't Allow every save there fails until it is allowed.
export function saveWords(state, file, os) {
  if (state === "saving") return tr`Saving ${file}…`;
  if (state === "saved") return tr`Saved to your Downloads folder as ${file}.`;
  return os === "mac"
    ? tr`${file} wasn't saved. If macOS asked about your Downloads folder and you chose Don't Allow, turn on Downloads Folder for 6529 Validator in System Settings › Privacy & Security › Files and Folders, then save it again.`
    : tr`${file} wasn't saved. Try saving it again.`;
}

// A link to one of the node's files (the certificate, the day's figures):
// in a browser the link itself; in the app's window, which saves only the
// page's own blob: files, read and saved as one (rc.10).
export function fileLink(S, A, href, file, label) {
  const app = !!(S.session && S.session.app);
  return h("a", { href, download: file, onclick: app ? async (e) => {
    e.preventDefault();
    try {
      const r = await fetch(href, { credentials: "same-origin", cache: "no-store" });
      if (!r.ok) throw new Error(String(r.status));
      saveBlob(S, A, await r.blob(), file);
    } catch (_) { A.flash(tr`${file} couldn't be saved. Try again in a minute.`, true); }
  } : null }, label);
}

// The card as a PNG Blob, or null where the browser can't draw it.
async function cardPng(sheet, o) {
  try {
    const cs = getComputedStyle(document.documentElement);
    const v = (n) => cs.getPropertyValue(n).trim();
    // The canvas draws text only in fonts already loaded (
    // the hash came out in a Courier-like fallback).
    try { await Promise.all([document.fonts.load("600 26px Montserrat"), document.fonts.load("400 24px 'Validator Mono'")]); } catch (_) { /* the fallbacks stand */ }
    const orig = sheet.querySelector("svg.shield");
    const svg = orig.cloneNode(true);
    // The ring's words are drawn on the canvas, in the page's own fonts: an
    // SVG loaded as an image can't use web fonts, so they came out in Arial.
    const words = [...orig.querySelectorAll("text")].map((t) => {
      const c2 = getComputedStyle(t);
      return { text: t.textContent, x: Number(t.getAttribute("x")) || 0, y: Number(t.getAttribute("y")) || 0, anchor: t.getAttribute("text-anchor") || "start", fill: c2.fill, weight: c2.fontWeight || "600", size: parseFloat(c2.fontSize) || 14, spacing: c2.letterSpacing && c2.letterSpacing !== "normal" ? parseFloat(c2.letterSpacing) : 0, hidden: c2.display === "none" || c2.visibility === "hidden" };
    });
    for (const t of [...svg.querySelectorAll("text")]) t.remove();
    const resolve = (el) => {
      for (const a of ["fill", "stroke", "stop-color"]) {
        const x = el.getAttribute && el.getAttribute(a);
        if (x && x.startsWith("var(")) el.setAttribute(a, v(x.slice(4, -1)));
      }
      if (el.getAttribute && el.getAttribute("class") === "pic-disk") el.setAttribute("fill", v("--pic-disk"));
      for (const k of el.children || []) resolve(k);
    };
    resolve(svg);
    const vb = String(orig.getAttribute("viewBox") || "0 0 760 760").split(/\s+/).map(Number);
    svg.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    svg.setAttribute("width", "760");
    svg.setAttribute("height", "760");
    const load = (src) => new Promise((res, rej) => { const im = new Image(); im.onload = () => res(im); im.onerror = rej; im.src = src; });
    const img = await load("data:image/svg+xml;charset=utf-8," + encodeURIComponent(new XMLSerializer().serializeToString(svg)));
    let glyph = null;
    try { glyph = await load("/assets/glyph-6529.svg"); } catch (_) { /* the words carry it */ }
    // The day's picture, drawn beside its name.
    let ros = null;
    try {
      const rs = rosetteSvg(o.root, CARD_PIC, "");
      resolve(rs);
      rs.setAttribute("xmlns", "http://www.w3.org/2000/svg");
      rs.setAttribute("width", String(CARD_PIC));
      rs.setAttribute("height", String(CARD_PIC));
      ros = await load("data:image/svg+xml;charset=utf-8," + encodeURIComponent(new XMLSerializer().serializeToString(rs)));
    } catch (_) { /* the name carries it */ }
    const W = 1080, H = 1350, M = 90;
    const cv = document.createElement("canvas");
    cv.width = W; cv.height = H;
    const g = cv.getContext("2d");
    g.fillStyle = v("--surface"); g.fillRect(0, 0, W, H);
    if (glyph) {
      // the glyph is white on the dark card; inverted on a light one
      const light = document.documentElement.getAttribute("data-theme") === "light";
      if (light) g.filter = "invert(1)";
      g.drawImage(glyph, M, 52, 44, 44);
      g.filter = "none";
    }
    // The words beside the glyph, so a post says what made it
    // (a stranger saw a glyph and a chain ID).
    g.textAlign = "left";
    g.fillStyle = v("--ink-1"); g.font = "600 28px Montserrat, sans-serif";
    g.fillText("6529 Validator", M + (glyph ? 60 : 0), 84);
    const L = cardLayout((text, font) => { g.font = font; return g.measureText(text).width; }, o, W, H);
    g.drawImage(img, (W - L.size) / 2, L.top, L.size, L.size);
    // The ring's words over it, at the same scale the image was drawn at
    // (the SVG keeps its aspect, centred in the square).
    const k = L.size / (vb[2] || 760), offY = (L.size - (vb[3] || vb[2] || 760) * k) / 2;
    for (const t of words) {
      if (t.hidden || !t.text) continue;
      g.font = `${t.weight} ${t.size * k}px Montserrat, sans-serif`;
      g.fillStyle = t.fill || v("--ink-3");
      g.textAlign = t.anchor === "middle" ? "center" : t.anchor === "end" ? "right" : "left";
      if ("letterSpacing" in g) g.letterSpacing = `${t.spacing * k}px`;
      g.fillText(t.text, (W - L.size) / 2 + (t.x - (vb[0] || 0)) * k, L.top + offY + (t.y - (vb[1] || 0)) * k);
    }
    if ("letterSpacing" in g) g.letterSpacing = "0px";
    g.textAlign = "right";
    g.fillStyle = v("--ink-3"); g.font = "600 24px Montserrat, sans-serif";
    // Sentence case, as the page writes a date (B71).
    g.fillText(`${o.test ? `Test network “${o.test}” · ` : ""}${dayDate(o.day, true)}`, W - M, 82);
    g.textAlign = "center";
    const colour = { nick: "--ink-3", name: "--ink-1", iheld: "--ink-1", dayOne: "--ink-1", sentence: "--ink-2", hash: "--ink-3", foot: "--ink-2" };
    for (const ln of L.lines) {
      g.fillStyle = v(colour[ln.kind]); g.font = ln.font;
      // the picture centred over the first line of the name's block, as on
      // the page
      if (ros && ln.kind === (o.nick ? "nick" : "name")) g.drawImage(ros, (W - CARD_PIC) / 2, ln.y - (ln.kind === "nick" ? 20 : 48) - 16 - CARD_PIC, CARD_PIC, CARD_PIC);
      g.fillText(ln.text, W / 2, ln.y);
    }
    return await new Promise((done) => cv.toBlob((b) => done(b || null), "image/png"));
  } catch (_) {
    return null;
  }
}

// On a phone, the way back from a page the tab bar doesn't name.
export const backLink = () => h("a.backlink", { href: "/", "data-nav": "" }, h("span.flip", icon("arrow", "")), tr("Today"));
