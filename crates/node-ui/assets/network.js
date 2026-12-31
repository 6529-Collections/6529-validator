import { tr } from "./language.js";
// Network (UI-SPEC §5.8, rebuilt for B96: "Network page shows everything
// except the network"). Top to bottom, from what the node holds:
//   1. How big the network is: validators and accounts on the day's roster,
//      and the share of the counted TDH that has signed, against the 2/3
//      line that makes the day agreed (the ring's meaning, not the ring).
//   2. Who takes part: each account, heaviest first, and its validators
//      (one key, one machine), with where each runs from its newest signed
//      report (D159), its weight, its days signed and today's signature.
//   3. Validators by version and by location: the validating TDH by
//      release; the validators at home, in an office or a data center, by
//      continent and by the country they name.
//   4. How this computer is connected: its peers, what each is where
//      known, through Tor or direct.
//   5. Folded: who served the history (D156) and the technical figures.
// A joiner shows the newest day it has checked; before any, what peers
// report and why it can't say more yet. Never an empty page.

import { h, s as svg, icon, plural, pct, fmt, short, dayDate, here, hhmm, hereFrom, relAt, DAY, helpLink, howBox, utcHere, tdhShort } from "./lib.js";
import { meterTotals, meterWords, share, split, weightBar, bar, working } from "./shield.js";
import { countryOf, CONTINENT_NAME } from "./countries.js";
import * as V from "./views.js";
import { loadPeers, midId } from "./peers.js";
import { sourcesWords, sourcesList, SOURCES_HEAD } from "./pages.js";
import { torSpeed } from "./torspeed.js";
import { chainDayOf, chainOf, rosterOf } from "./dayline.js";
import { healthModel, healthBlock } from "./health.js";

const mainOf = (...kids) => h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids));

// Each day this validator holds a checked certificate of (the heaviest
// result) and each day other validators report and it can't check yet.
function daysKnown(S) {
  const nw = S.network || {};
  const checked = new Map();
  for (const c of V.netFacts(S).days) if (c.verified_here !== false) checked.set(c.cycle_day, c);
  const reported = new Map();
  for (const c of nw.reported || []) {
    if (checked.has(c.cycle_day)) continue;
    const x = reported.get(c.cycle_day);
    if (!x || c.signed_weight > x.signed_weight) reported.set(c.cycle_day, c);
  }
  return { checked, reported };
}

// The day the page leads with: today once this validator holds anything of
// it (a certificate, a report, or today's roster while connected), else the
// newest day it knows of, else today.
export function leadDay(S) {
  const st = S.status;
  const nw = S.network || {};
  const { checked, reported } = daysKnown(S);
  const today = st.today;
  // before the network's first day, that day
  const d1 = V.networkFirstDay(S);
  if (d1 != null && today < d1) return d1;
  const roster = nw.cycle_day === today && nw.w > 0 && (nw.roster_weights || []).length > 0 && st.net.peers > 0;
  if (checked.has(today) || reported.has(today) || roster) return today;
  const all = [...checked.keys(), ...reported.keys()];
  return all.length ? Math.max(...all) : today;
}

// The base for every share of a day, said whole ("that voted" and "that voted the day before" read as two amounts).
const VOTED = "of the counted TDH";
// One account, or a few, deciding a day, in Today's words ("one person runs the show", and a limit "from nowhere"). The limit
// counts the parties on the day's list (P53 §6.3), so it is said as
// accounts that take part.
// From views.js, so Network and Today say them in one set of words.
// "one person deciding is the opposite of the point";
// the limit starts at six parties (P53 §6.3), and the words say on what.
// One source for Today, Network and the peak (
// the pages named the network's two accounts in two ways; D149's words
// are views.js's, "the two accounts that belong to the network").
// On the page they read as "one whale decides"; they are
// the ring's How? now (as on Today), so the lede says only who signed.
const FEW = V.FEW_DECIDE;
const CAP_LATER = V.CAP_STARTS;
// Day one has no day before: its base is the TDH of the accounts that
// signed it (P53 §6.2: "of the TDH that voted the day
// before" on a day with no day before).
const TOOK_PART = "of the TDH that took part";
// When a day is agreed, said once in plain words (
// "agreed, which is called Strong" read as two states).
const agreedAt = () => tr`A day is agreed once more than ${"2/3"} (66.7%) of the counted TDH has signed one result.`;


// The headline and lede for the day the meter shows, from the meter's own
// model, so the words and the figure never disagree (B41).
export function netHead(S, O, m) {
  const st = S.status;
  const now = S.now ? S.now() : st.now_unix;
  const d1 = V.networkFirstDay(S);
  // The date, as Today's headline has it (
  // "Today is agreed." here, "Sat 14 Nov is agreed." there); day one by
  // its name.
  const name = m.day === d1 ? "Day one" : dayDate(m.day);
  const T = meterTotals(m);
  const fr = T.w ? T.lead / T.w : 0;
  const W_ = meterWords(m);
  const cert = certOf(S, m.day);
  const acc = cert ? cert.signing_accounts : null;
  if (m.heard) {
    const u = m.heard;
    // Ledes of 20 words (docs/ui-words.md).
    return { h1: `${name} is ${u.heard_final ? "final" : u.heard_strong ? "agreed" : "being signed"}.`, lede: tr`Validators ${O.this} reached say ${plural(u.heard_accounts, "identity", "identities")} signed it. ${O.This} shows its certificate once it has the history.` };
  }
  if (m.mode === "connecting" && m.reason) {
    return { h1: tr("Connecting to the network."), lede: `${m.reason}. ${O.This} shows the network's days here once it is connected.` };
  }
  if (m.mode === "connecting") {
    // The time in the lede, the headline in 8 words.
    if (now < m.day * DAY) return { h1: tr`${name} starts ${relAt(m.day * DAY, now)}.`, lede: tr`It starts at ${here(m.day * DAY)}. ${O.This} is connected to ${plural(st.net.peers, "other validator")}.` };
    return { h1: tr("Nothing reported yet."), lede: tr`${O.This} is connected to ${plural(st.net.peers, "other validator")}. No certificate of ${dayDate(m.day)} has reached it yet.` };
  }
  if (m.reported) {
    // The state, then who says it (a 10-word headline
    // and a 40-word lede); who signed, and what few accounts mean, are the
    // ring's How?.
    const who = plural(m.reported, "validator");
    const say = m.reported === 1 ? "says" : "say";
    return {
      h1: W_.big === "Agreed" ? tr`${name} is agreed, as reported.` : tr`${name} is being signed, as reported.`,
      lede: `${who} ${O.this} reached ${say} ${W_.big === "Agreed" ? "so" : `${share(fr)} has signed it`}. ${O.This} checks it itself once it has the network's history.`,
    };
  }
  // The definition of Strong, and a split day that is agreed said
  // as agreed ("two results" beside Strong in the table).
  const why = agreedAt();
  if (T.second > 0) return W_.big === "Agreed" ? { h1: tr`${name} is agreed.`, lede: tr`A second result also got signatures. ${pct(fr)} ${VOTED} signed the agreed result, and ${pct(T.second / T.w)} signed another.` } : { h1: tr`${name} has two results.`, lede: tr`One result holds ${pct(fr)} ${VOTED}, the other ${pct(T.second / T.w)}. ${why}` };
  // Two sentences, never a garden path. Day one
  // has no day before: only the accounts that sign it take part (P53
  // §6.2), so all of them together hold 100%.
  const dayOneAll = m.day === d1 && fr >= 0.9995;
  const signed = acc === 1 && W_.big === "Agreed" ? `1 identity signed ${m.day === d1 ? "day one" : dayDate(m.day)}.`
    : acc === 1 ? `1 identity signed the day's result. It holds ${pct(fr)} ${VOTED}.`
    : acc != null && dayOneAll && V.dayOneRule(S, m.day) ? `${plural(acc, "identity", "identities")} signed the same result. On day one only the identities that sign take part.`
      : acc != null ? `${plural(acc, "identity", "identities")} signed the same result. Together they hold ${pct(fr)} ${VOTED}.` : `${pct(fr)} ${VOTED} signed.`;
  // What this machine heard before Tor was blocked (
  // "Yesterday is agreed" with no validator connected), in the lede
  // (a 13-word headline).
  const before = { BLOCKED: "Tor was blocked", FAILED: "Tor was blocked", LOST: "it lost Tor", OFFLINE: "the internet connection dropped", PORTAL: "this network asked for a sign-in" }[V.torUse(st)];
  const heardBefore = before && !st.net.peers ? `${O.This} heard this before ${before}. ` : "";
  // counts: a lede that only says who signed, which the health tiles carry
  const dayOneWhy = acc != null && dayOneAll && V.dayOneRule(S, m.day);
  if (W_.big === "Agreed") return { h1: tr`${name} is agreed.`, lede: `${heardBefore}${signed}`, counts: !heardBefore && !dayOneWhy };
  // What agreed means is the ring's How? and the figures' line (a 39-word lede said it twice on one page).
  if (m.final) return { h1: tr`${name} wasn't agreed.`, lede: signed, counts: !dayOneWhy };
  if (T.lead === 0) return { h1: tr`No signatures for ${name} yet.`, lede: tr`Validators sign from about ${here(m.day * DAY + 900)}.` };
  // No colon fragment.
  return { h1: tr`${name} is being signed.`, lede: `${acc != null ? `${plural(acc, "identity", "identities")} ${acc === 1 ? "has" : "have"} signed so far. Together they hold ${pct(fr)} ${VOTED}.` : `${pct(fr)} ${VOTED} has signed so far.`}`, counts: true };
}

// The certificate behind a day: checked, else reported.
function certOf(S, day) {
  const { checked, reported } = daysKnown(S);
  const r = V.recordOf(S, day);
  return (r && V.mainCert(r)) || checked.get(day) || reported.get(day) || null;
}

// ---------------------------------------------------------------- 1. size

// Each machine of the members, with its account.
const machinesOf = (mem) => (mem ? mem.accounts.flatMap((a) => a.machines.map((k) => ({ ...k, account: a }))) : []);

// The chain's roster of the day the members are of (rc.26):
// from rule version 5 consensus, the day's
// attestations and the awards all read it, and every computer that follows
// the chain holds the same one (GET /api/v1/chain/roster). This computer's
// own list holds only the accounts whose authorization it could check, so
// one started late listed 69 of about 292 validators. Taken whenever it is
// today's and whole, whatever day the own list is of, or with none; a
// chain behind holds an older day's (chainBehind). Read of another chain
// than the one GET /chain names now (a relaunch): none until it is read
// again. A roster read before GET /chain answered names no chain, and is
// taken (rosterDue asks it again to name one). One rule with Today's and
// the certificate's list (dayline.js rosterOf, 0.31.1).
export const chainRosterOf = (S) => rosterOf(S, S.status.today);
// The chain this computer runs (dayline.js chainOf).
export { chainOf };
// Whether the page asks GET /chain/roster now (app.js): until it holds
// today's whole roster of the chain it runs. A day's roster is fixed once
// the chain holds it, so it is asked again only on the next day, or for a
// relaunched chain. A chain catching up is asked too: a head that lags
// into the day before already holds today's roster (chain-api
// roster::served), and chainRosterOf takes none of another day.
export function rosterDue(S) {
  const r = S.chainRoster;
  const whole = !!(r && S.status && r.held && r.day === S.status.today && r.validators > 0 && (r.keys || []).length === r.validators);
  return !(whole && S.chainRosterOf === chainOf(S));
}
// How often it is asked, in ms: each 15 s, or each minute while the chain
// catches up, when the driver's passes are busiest.
export const rosterEvery = (S) => (S.chain && S.chain.state === "catching_up" ? 60000 : 15000);
// Why the counts are the own list's while the chain runs here: "catching
// up" only while the chain says so (GET /chain's state); a chain whose
// roster answer is of an earlier day has no block of today yet. Null with
// no own list to count, today's roster taken, or nothing to say.
export function chainBehind(S, mem) {
  if (!mem || chainRosterOf(S)) return null;
  const r = S.chainRoster;
  const state = (S.chain && S.chain.state) || (r && r.state) || null;
  if (state === "catching_up") return "catching_up";
  return r && r.day < S.status.today ? "no_block" : null;
}

// The members as the chain's roster lists them: every key on it under its
// account on the chain, with its weight there, and what this computer's
// own list knows of the key (its days signed, today's signature, its
// report, its connection) joined by keyId. A key the own list lacks is
// listed and counted too, each of those facts not known here (chainOnly).
// The own list's facts join only where it is of the roster's day; with no
// own list of that day every row is the chain's alone.
export function chainMembers(S, mem, r) {
  const own = mem && mem.cycle_day === r.day ? mem : null;
  const known = new Map(machinesOf(own).map((k) => [String(k.key_id).toLowerCase(), k]));
  const mine = new Set((S.status.keys || []).map((k) => String(k.key && k.key.key_id).toLowerCase()));
  const by = new Map();
  for (const e of r.keys) {
    const id = String(e.key_id).toLowerCase();
    const weight = Number(e.weight) || 0;
    const { account: off, ...facts } = known.get(id) || {};
    const k = off ? { ...facts, weight } : mine.has(id) ? { ...chainOnly(e, weight, true, r.day), ...ownFacts(S, id, r.day) } : chainOnly(e, weight, false, r.day);
    const key = String(e.account).toLowerCase();
    if (!by.has(key)) by.set(key, { wallet: e.account, weight: 0, own: false, machines: [], off: null });
    const a = by.get(key);
    a.off = a.off || off || null;
    a.weight += weight;
    a.own = a.own || k.own || !!(off && off.own);
    a.machines.push(k);
  }
  const accounts = [...by.values()].map(({ off, ...a }) => ({
    ...a,
    // An identity's account by the wallet its own list names, where known.
    wallet: off && a.wallet.length > 42 ? off.wallet : a.wallet,
    // Its TDH before the limit (capLine) only where its own list cut it to
    // the very weight the chain's list gives it; the two are otherwise
    // weighed apart, and no line compares them.
    tdh: off && off.tdh > off.weight && off.weight === a.weight ? off.tdh : a.weight,
  })).sort((x, y) => y.weight - x.weight);
  return { ...(own || {}), cycle_day: r.day, signers_from: own ? own.signers_from : null, w: Number(r.w) || (own ? own.w : 0), accounts, chain: true };
}
// A key on the chain's list that this computer's own list lacks: its key,
// code and weight from the chain; nothing else known here. Its account on
// its first day on the chain's list (8.1's `first`) is said as such.
function chainOnly(e, weight, own, day) {
  return {
    key_id: e.key_id, code: e.key_code, weight, own, chain_only: true, today: "NOT_KNOWN", signed_unix: null,
    ...(e.first ? { listed_from: day } : {}),
    first_signed_day: null, first_signed_sure: false, last_signed_day: null, unknown_after_last: null,
    signed_7: 0, signed_30: 0, known_7: 0, known_30: 0, unknown_7: 0, unknown_30: 0, report: null, link: null,
  };
}
// This computer's own key on the chain's list though not on its own list
// (rc.26): what it knows of its own signatures, from its status: today's,
// the first and newest days it signed, and its last 7 days before `day`
// as the members count them (MemberMachine.signed_7, members.rs
// strong_final): of the days from the first its authorization counts,
// those whose final Strong certificate this computer holds, and of those
// the ones with its signature; a day without one here is not known here.
function ownFacts(S, id, day) {
  const st = S.status;
  const key = (st.keys || []).find((k) => String(k.key && k.key.key_id).toLowerCase() === id);
  const mine = (r) => r && (r.keys || []).find((x) => String(x.key_id).toLowerCase() === id);
  const recs = new Map();
  for (const r of [...(S.cycles || []), ...(st.cycles || [])]) recs.set(r.day, r);
  const o = mine(recs.get(st.today));
  const now = S.now ? S.now() : st.now_unix;
  const signed = !!o && o.outcome === "SIGNED";
  const closed = now >= st.today * DAY + 19 * 3600;
  const from = key && key.counts_from_day != null ? key.counts_from_day : null;
  let signed_7 = 0, known_7 = 0, unknown_7 = 0;
  for (let d = day - 7; d < day; d++) {
    if (from != null && d < from) continue;
    const r = recs.get(d);
    const c = r ? V.mainCert(r) : null;
    if (!(V.isFinal(c) && c.level === "STRONG")) { unknown_7++; continue; }
    known_7++;
    if (mine(r) && mine(r).in_certificate) signed_7++;
  }
  const first = key && key.first_signed_day != null ? key.first_signed_day : null;
  return {
    today: signed ? "SIGNED" : closed ? "MISSED" : "NOT_YET", signed_unix: signed ? o.signed_unix || null : null,
    first_signed_day: first, first_signed_sure: first != null && key.first_signed_sure === true,
    last_signed_day: key && key.last_signed_day != null ? key.last_signed_day : null,
    signed_7, known_7, unknown_7,
  };
}

// The day's size and signed share, as the members and the meter hold them.
function sizeOf(S, O, mem, m) {
  const nw = S.network || {};
  const c = certOf(S, m.day);
  const T = meterTotals(m);
  const ks = machinesOf(mem);
  const rep = !mem && !!m.reported;
  return {
    rep,
    validators: mem ? ks.length : c && c.key_count ? c.key_count : nw.cycle_day === m.day && nw.keys ? nw.keys : null,
    accounts: mem ? mem.accounts.length : c && c.roster_accounts ? c.roster_accounts : nw.cycle_day === m.day && nw.accounts ? nw.accounts : null,
    signedKeys: mem ? ks.filter((k) => k.today === "SIGNED").length : c ? c.signed_keys : null,
    fr: T.w ? T.lead / T.w : 0,
    second: T.w ? T.second / T.w : 0,
    agreed: meterWords(m).big === "Agreed",
    c,
  };
}

// The network's size for the headline: the largest of this validator's own
// list, the roster of the day's certificate when it holds another result
// than its own, and the roster of the certificate with the most signers it
// checked on another validator's roster (NetworkView.peer_roster, set only
// while its own lease is short of the week). A figure that isn't its own
// list's is the size other validators report; the node counts that
// roster's keys as its own grants place them, so the figure can't pass the
// keys the day authorizes here.
export function headSize(S, mem, z) {
  const nw = S.network || {};
  const own = { validators: z.validators, accounts: z.accounts, reported: false };
  const c = z.c;
  const day = mem ? mem.cycle_day : null;
  const theirs = c && c.cycle_day === day && !V.ownRoot(V.recordOf(S, day), c);
  const p = mem && nw.peer_roster && nw.peer_roster.cycle_day === day ? nw.peer_roster : null;
  const all = [
    own,
    theirs ? { validators: c.key_count, accounts: c.roster_accounts, reported: true } : null,
    p ? { validators: p.keys, accounts: p.accounts, reported: true, peer: true } : null,
  ].filter((x) => x && x.validators > 0 && x.accounts > 0);
  // The most validators, then the most accounts; its own list on a tie.
  const best = all.reduce((a, b) => (b.validators > a.validators || (b.validators === a.validators && b.accounts > a.accounts) ? b : a), own);
  return { ...best, own: own.validators };
}

// The headline and lede with members: the network's size from the chain's
// roster (cr), or one other validators report; else how many validators
// this computer's own list holds, said as what it knows (rc.26). Then the
// day's signed share against the line that makes it agreed.
function sizeHead(S, O, mem, z, m, cr = null) {
  const st = S.status;
  const today = mem.cycle_day === st.today;
  const name = mem.cycle_day === V.networkFirstDay(S) ? "day one" : today ? "today" : dayDate(mem.cycle_day);
  const final = z.c && V.finalNow(S, z.c);
  // The network's size from the chain's roster where it is today's
  // (chainRosterOf), whatever day the own list is of; else this computer's
  // own list.
  const size = cr ? { validators: cr.validators, accounts: cr.accounts } : { validators: z.validators, accounts: z.accounts };
  const vs = plural(size.validators, "validator"), as = plural(size.accounts, "identity", "identities");
  // "take part": while only some have signed, "sign today" read as all of
  // them (B96 review).
  // The numbers lead to the list of who they are (rc.8: a tester
  // couldn't find it).
  const who = h("a.netcount", { href: "/network#who", "data-nav": "" }, tr`${vs} from ${as}`);
  // rc.26: its own list holds only the accounts whose authorization this
  // computer could check, so its count is said as what this computer
  // knows, never as the network's (testers: 69 of the network's 292 shown
  // as the network), in the headline's 8 words; the eyebrow has the day.
  const h1 = cr ? [who, cr.validators === 1 ? " takes part today." : " take part today."] : [tr`${O.This} knows `, who, "."];
  const base = V.dayOneRule(S, mem.cycle_day) ? TOOK_PART : VOTED;
  const lede = z.agreed ? tr`${pct(z.fr)} ${base} signed ${name}, so it is agreed.`
    : final ? tr`${pct(z.fr)} ${base} signed ${name}, under the ${"2/3"} that agrees a day.`
      : tr`So far ${pct(z.fr)} ${base} has signed${today ? "" : ` ${name}`}. The day is agreed above ${"2/3"}.`;
  // Under the health tiles, which carry the figures (rc.18 review: the lede
  // said them again beside them): only whether the day is agreed.
  const Name = name.charAt(0).toUpperCase() + name.slice(1);
  const short = z.agreed ? `${Name} is agreed.` : final ? `${Name} wasn't agreed.` : today ? tr`Not agreed yet. A day is agreed above ${"2/3"}.` : tr`${Name} isn't agreed yet. A day is agreed above ${"2/3"}.`;
  // Without the chain's roster, a larger size other validators'
  // certificates show in the lede, never as the network's: from a checked
  // peer roster (NetworkView.peer_roster) only the keys whose authorization
  // this computer holds, said so; from a certificate, its roster's keys.
  // Its own share of the day, worked out on a roster that lacks part of the
  // week, reads high, so whether the day is agreed is left to the figures.
  const big = cr ? null : headSize(S, mem, z);
  if (big && big.reported) {
    const said = big.peer ? tr`Other validators' certificates list ${plural(big.validators, "validator")} whose authorization ${O.this} holds.` : tr`Other validators' certificates list ${plural(big.validators, "validator")}.`;
    return { h1, lede: said, short: said };
  }
  return { h1, lede, short };
}
// The headline from the chain's roster with no own list here (rc.26: a
// joiner, or the first minutes of a day): the network's size, and the
// day's state, as the page says it without members, under it.
function chainHead(S, O, m, cr) {
  const said = netHead(S, O, m).h1;
  const who = h("a.netcount", { href: "/network#who", "data-nav": "" }, tr`${plural(cr.validators, "validator")} from ${plural(cr.accounts, "identity", "identities")}`);
  return { h1: [who, cr.validators === 1 ? " takes part today." : " take part today."], lede: said, short: said, counts: false };
}

// The day's signed share on a wide bar, the 2/3 line drawn thin at any
// width (weightBar's mark is sized for the narrow rows of The last days):
// green once agreed, hatched while only reported, a second result's share
// striped from the right.
let scaleId = 0;
function scaleBar(z, reported) {
  const id = `nsb${++scaleId}`;
  const fr = Math.max(0, Math.min(1, z.fr)), sec = Math.max(0, Math.min(1, z.second));
  const fill = reported ? `url(#${id})` : z.agreed && !sec ? "var(--holds)" : "var(--ink-2)";
  return svg("svg", { class: "nbar", viewBox: "0 0 100 10", preserveAspectRatio: "none", "aria-hidden": "true" },
    svg("defs", svg("pattern", { id, width: 3, height: 3, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, svg("rect", { width: 1.1, height: 3, fill: "var(--ink-3)" })),
      svg("pattern", { id: id + "o", width: 3, height: 3, patternUnits: "userSpaceOnUse", patternTransform: "rotate(-45)" }, svg("rect", { width: 3, height: 3, fill: "var(--line-2)" }), svg("rect", { width: 1.5, height: 3, fill: "var(--ink-2)" }))),
    svg("rect", { x: 0, y: 2, width: 100, height: 6, rx: 1, fill: "var(--raised)" }),
    fr > 0 ? svg("rect", { x: 0, y: 2, width: (fr * 100).toFixed(2), height: 6, rx: 1, fill }) : null,
    sec > 0 ? svg("rect", { x: (100 - sec * 100).toFixed(2), y: 2, width: (sec * 100).toFixed(2), height: 6, rx: 1, fill: `url(#${id}o)` }) : null,
    svg("line", { x1: "66.667", x2: "66.667", y1: 0, y2: 10, stroke: z.agreed && !reported && !sec ? "var(--holds)" : "var(--ink-1)", "stroke-width": 2, "vector-effect": "non-scaling-stroke" }));
}

// Who signed a day, where few accounts decide it or peers report it: the
// ring's How? on Today, said here once ("one whale
// decides" in the lede).
function ringHow(S, O, m, c) {
  const acc = c ? c.signing_accounts : null;
  const d1 = V.networkFirstDay(S);
  const capOff = !!(c && (c.flags || []).includes("CAP_INACTIVE"));
  const lower = m.day === d1 ? "day one" : dayDate(m.day);
  const few = acc != null && acc < 6 && meterWords(m).big === "Agreed";
  return m.reported && acc != null ? `${plural(m.reported, "validator")} ${O.this} reached say ${plural(acc, "identity", "identities")} signed ${lower}.${few ? ` ${FEW}` : ""}`
    : few ? FEW : capOff && acc != null && acc >= 6 ? CAP_LATER : null;
}

// The day's TDH, which is what 2/3 is of (rc.9: "show much TDH is
// registered for tomorrow and how much voted ... because we are talking
// about the most important metric and what 2/3rds actually relates to"):
// W, the signed TDH and the 2/3 line in TDH, the bar from 0 to W; under a
// rule, tomorrow's TDH as far as it has reached this computer and the
// day's total. Never from the header's total alone: from the switch day
// it counts the zero and dead addresses too (D168).
export function tdhFigures(S, mem, z, m) {
  const nw = S.network || {};
  const c = z.c;
  const day = m.day;
  const T = meterTotals(m);
  // W and the counts beside it from one source (rc.26: a certificate's W
  // beside the chain's counts read as the network's 2/3): the day's
  // certificate's W with its roster's accounts and keys and its signers;
  // else this computer's own list's, or its view's.
  const src = c && c.w ? "cert" : mem && mem.w ? "own" : nw.cycle_day === day && nw.w ? "view" : null;
  const W = src === "cert" ? c.w : src === "own" ? mem.w : src === "view" ? nw.w : null;
  const signed = c ? c.signed_weight : W != null ? Math.round(z.fr * W) : null;
  const counts = src === "cert" ? { accounts: c.roster_accounts || null, validators: c.key_count || null, signed: c.signing_accounts ?? null, ours: !!c.ours }
    : src === "own" ? { accounts: mem.accounts.length, validators: machinesOf(mem).length, signed: mem.accounts.filter((a) => a.machines.some((k) => k.today === "SIGNED")).length, ours: true }
      : src === "view" ? { accounts: nw.accounts || null, validators: nw.keys || null, signed: null, ours: true }
        : { accounts: null, validators: null, signed: null, ours: false };
  const signedAccounts = counts.signed;
  const next = nw.next_members || [];
  const tomorrow = day === S.status.today && next.length ? {
    tdh: next.reduce((t, n) => t + (n.tdh || 0), 0),
    accounts: nw.next_accounts != null ? nw.next_accounts : next.length,
    keys: nw.next_keys != null ? nw.next_keys : next.reduce((t, n) => t + (n.keys || 0), 0),
  } : null;
  const hd = nw.newest_agreed_header && nw.newest_agreed_header.cycle_day === day ? nw.newest_agreed_header : null;
  // All TDH only where the day's total counts the burn addresses (views.js
  // countsBurns: one TDH, no second figure).
  const total = V.countsBurns(S, day) ? (c && c.network_tdh) || (hd && hd.total_tdh) || null : null;
  // A total under W is no total of that day (a test fixture, an old view).
  const all = total != null && (W == null || total >= W) ? total : null;
  return { W, src, counts, signed, signedAccounts, need: W != null ? (2 * W) / 3 : null, strongAt: c && c.strong_unix ? c.strong_unix : null, tomorrow, all, lead: T.lead };
}

// The figures under the headline: the day's TDH in three numbers, the bar
// in TDH with its 2/3 line, tomorrow's and the day's total under a rule.
const twoThirdsSeen = () => tr`${"2/3"} of what your validator sees`;
function sizeCard(S, O, mem, z, m, cr = null) {
  const day = m.day;
  const c = z.c;
  const final = c && V.finalNow(S, c);
  const now = S.now ? S.now() : S.status.now_unix;
  const today = day === S.status.today;
  // Day one's own rule, never on a later chain's first day (D168).
  const dayOne = V.dayOneRule(S, day);
  const F = tdhFigures(S, mem, z, m);
  const t = (n) => (n == null ? "–" : tdhShort(n));
  const num = (k, v, ...sub) => h("div.nstat", h("span.label", k), h("div.num.tdhnum", v), ...sub.filter(Boolean).map((x) => h("p.tdhsub", x)));
  // Signing closes at 19:00 UTC and the day is final at 19:30 (P53 §9).
  const closeAt = day * DAY + 19 * 3600, finalAt = closeAt + 1800;
  const when = c ? (final ? tr`Final since ${hereFrom(finalAt, now)}` : now >= closeAt ? tr`Final at ${here(finalAt)}` : tr`Signing closes at ${here(closeAt)}`) : null;
  // Day one had no day before: its base is the TDH of the accounts that
  // sign it (P53 §6.2).
  const wLabel = dayOne ? "TDH taking part" : today ? "Validating TDH today" : "Validating TDH";
  const capOff = !!(c && (c.flags || []).includes("CAP_INACTIVE"));
  // The counts beside W are W's source's (tdhFigures), said as whose
  // where they differ from the headline's (rc.26): this computer's own
  // roster's as known here, unless they are the chain roster's size for
  // the day; another result's certificate's as the certificate's, its
  // signers' roster, where they differ from the counts the headline gives
  // (the chain roster's, else this computer's own list's).
  const n = F.counts;
  const ch = cr && cr.day === day ? cr : null;
  const same = (x) => !!x && n.validators === x.validators && n.accounts === x.accounts;
  const head = ch || (mem ? { accounts: mem.accounts.length, validators: machinesOf(mem).length } : null);
  const whose = n.ours ? (same(ch) ? "" : " known here") : F.src === "cert" && head && !same(head) ? " on the certificate" : "";
  // This computer's own view, not the day's (0.30.0: a validator with few
  // peers showed 131M TDH from 85 identities and 97 validators for three
  // days, while the chain agreed 487.2M for the day): W and its counts
  // said as what your validator sees, never as the day's, and the chain's
  // own figures for the day under them where the node holds them.
  // With no counts at all, a W of its own is still its own view.
  const local = n.ours && !same(ch);
  const label = !local ? wLabel : dayOne ? tr("TDH taking part your validator sees") : today ? tr("Validating TDH your validator sees") : tr("Validating TDH your validator saw");
  // "X of the network's Y" only where X is within Y (a key the chain's
  // roster doesn't list yet, or one it dropped, can make X the larger):
  // else X alone, the chain's own count in its row under the figures.
  const ofNet = (x, y, one, many) => (x <= y ? `${fmt(x)} of the network's ${plural(y, one, many)}.` : `${plural(x, one, many)}.`);
  const own = [n.validators != null ? plural(n.validators, "validator") : null, n.accounts != null ? plural(n.accounts, "identity", "identities") : null].filter(Boolean);
  const sees = !local ? null
    : ch && n.validators != null ? ofNet(n.validators, ch.validators, "validator")
      : ch && n.accounts != null ? ofNet(n.accounts, ch.accounts, "identity", "identities")
        : !ch && own.length ? `${own.join(" from ")}. The network may have more.`
          : null;
  const whoW = local ? sees : [n.accounts != null ? plural(n.accounts, "identity", "identities") : null, n.validators != null ? plural(n.validators, "validator") : null].filter(Boolean).join(" · ") + (n.accounts != null || n.validators != null ? whose : "");
  // Of the accounts that signed, out of the same accounts.
  const signedOf = n.signed == null || n.accounts == null ? null : local ? `${n.signed} of the ${plural(n.accounts, "identity", "identities")} your validator sees` : `${n.signed} of ${plural(n.accounts, "identity", "identities")}${whose}`;
  // The chain's figures for the day, where the node holds them: today's
  // roster (GET /chain/roster) and the day's tally (GET /chain/days).
  const chainW = ch && Number(ch.w) > 0 ? Number(ch.w) : null;
  const cd = local ? chainDayOf(S, day) : null;
  const tally = cd && cd.tally ? cd.tally : null;
  const agreed = !!(cd && (cd.applied || (tally && tally.passed)));
  const passed = z.agreed ? (F.strongAt ? `Passed at ${here(F.strongAt)}` : "Passed") : final ? "Not reached" : "Not yet";
  const T = F.tomorrow;
  // Tomorrow's figure is before the limit, every authorized account; the
  // card's main figure is after it: no third figure to compare them by
  // ("12.0M more than today's 509.2M" set the wrong two side
  // by side), and the limit named where it applies.
  // The limit from six accounts on the day's roster (P53 §6.3): W's
  // source's count, else the chain roster's, else this computer's own
  // list's, a lower bound (a certificate from a build before
  // roster_accounts names none, and kept the line before rc.26).
  const rosterAccounts = n.accounts ?? (ch ? ch.accounts : null) ?? (mem ? mem.accounts.length : null);
  const capOn = !capOff && rosterAccounts != null && rosterAccounts >= 6;
  const share = F.all && F.W != null && F.all >= F.W ? Math.round((100 * F.W) / F.all) : null;
  // Each row one way (rc.15): its name, the figure in bold with its
  // unit, then grey detail. The releases are Validators by version's card.
  const rows = [
    // "so far" kept together: at a phone's width "far" was left alone on
    // a line (rc.15). Its counts are the keys this computer has resolved,
    // a lower bound (NetworkView.next_keys), so known here (rc.26).
    T ? h("div.tdhrow", h("span.label", tr("Tomorrow, registered "), h("span.nw", tr("so far"))), h("span.tdhfig", tr`${t(T.tdh)} TDH`), h("span.tdhsub", [`${plural(T.accounts, "identity", "identities")} · ${plural(T.keys, "validator")} known here`, capOn ? "before the 19.99% limit" : null].filter(Boolean).join(" · "))) : null,
    F.all ? h("div.tdhrow", h("span.label", tr("All TDH")), h("span.tdhfig", tr`${t(F.all)} TDH`), share != null ? h("span.tdhsub", `${share < 1 && F.W > 0 ? tr("Under 1") : share}% of it ${today ? "validates today" : "validated"}`) : null) : null,
    // the chain's, beside what this validator sees
    local && ch ? h("div.tdhrow", h("span.label", tr("On the 6529 chain today")), chainW != null ? h("span.tdhfig", tr`${t(chainW)} TDH`) : null, h("span.tdhsub", `${plural(ch.accounts, "identity", "identities")} · ${plural(ch.validators, "validator")}`)) : null,
    // the TDH that signed the leading result on the chain, agreed or not
    tally ? h("div.tdhrow", h("span.label", tr("Signed on the 6529 chain")), h("span.tdhfig", tr`${t(Number(tally.weight))} TDH`), h("span.tdhsub", agreed ? tr("Agreed") : tr`so far · ${t(Number(tally.needed))} TDH needed`)) : null,
  ].filter(Boolean);
  const how = ringHow(S, O, m, c) ? howBox(ringHow(S, O, m, c), "certificate", "limits", tr("Who signed it")) : howBox(V.agreedHow(dayOne), "certificate", "strong", tr("What agreed means"));
  const cert = c && c.verified_here !== false && !m.reported ? h("a.more", { href: `/certificate/${day}`, "data-nav": "" }, h("span", tr("See the certificate")), icon("arrow", "")) : null;
  return h("section.card.sizecard.tdhcard.mt24", { "aria-label": tr("The day's TDH") },
    h("div.nstats", { "data-words": "data" },
      // The limit said only where it applies (P53 §6.3: from six accounts).
      // Each figure with its unit, as the rows and the bar have it (rc.15).
      num(label, `${t(F.W)} TDH`, whoW, !dayOne && capOn ? "After the 19.99% limit per identity." : null),
      num(final || z.agreed ? "Signed" : "Signed so far", [`${t(F.signed)} TDH`, h("span.tdhpct", ` ${pct(z.fr)}`)], signedOf),
      // 2/3 of this computer's own W, never as the day's bar beside the
      // chain's own figure (0.31.0)
      num(local ? twoThirdsSeen() : tr`${"2/3"} needed`, `${t(F.need)} TDH`, passed)),
    h("div.scale.mt20", scaleBar(z, !!m.reported),
      h("div.scaleline", { "data-words": "data" }, h("span.vh", tr`${pct(z.fr)} ${dayOne ? TOOK_PART : VOTED} signed.`), h("span", "0"), h("span.tick23", local ? twoThirdsSeen() : tr`${"2/3"} of ${dayOne ? "the TDH taking part" : "validating TDH"}`), h("span", tr`${t(F.W)} TDH`))),
    rows.length ? h("div.tdhrows.mt16", { "data-words": "data" }, rows) : null,
    // The foot: when signing closes, then what agreed means and the
    // certificate on one line (rc.15: the two links apart, a gap
    // between).
    when ? h("p.cap.mt12", `${when}.`) : null,
    h("div.factfoot", how, cert));
}

// ---------------------------------------------------------------- 2. who

const KIND = { home: "Home", office: "Office", rack: "Data center", "off-grid": "Off grid", sea: "At sea" };
const continentName = (c) => CONTINENT_NAME[String(c || "").toUpperCase()] || null;
const countryName = (c) => { const x = countryOf(c); return x ? x.name : null; };

// Where a machine runs, as its newest signed report says: the kind of
// place and the country where it publishes one, else its continent.
export function placeOf(r) {
  if (!r) return null;
  const kind = KIND[r.infrastructure] || null;
  const where = (r.country && countryName(r.country)) || continentName(r.continent);
  return [kind, where].filter(Boolean).join(" · ") || null;
}

// Where a machine runs on its row: this validator's own reading of the
// address of a machine it reaches directly at a hosting provider, to the
// region ("Frankfurt (europe-west3) · data center · Google": B78,
// MemberMachine.place, which no report carries), else what its report
// declares. A ground gateway cannot locate an orbital computer.
const addressPlace = (k) => k.report?.country === "XS" ? null : k.place;
export const whereOf = (k) => addressPlace(k) || placeOf(k.report);

// The time of a signature, short, in UTC or, with Show this computer's
// time on, the holder's time zone (the caption says which once, under the
// list).
const timeOf = (unix) => (unix ? `${hhmm(unix)}` : "");

// Today's state of one machine, as a mark. Only this computer's carries a
// time, when it signed (rc.9: another's was when its signature
// arrived here, which read as when it signed); a clock until it signs.
function todayMark(k, O) {
  // The zone in the mark itself where it is UTC (rc.10: the caption's
  // sentence for it cost the page 9 words); in this computer's own time
  // zone the caption says so.
  if (k.today === "SIGNED") return h("span.mark.ok", icon("check"), k.own && k.signed_unix ? tr`Signed ${timeOf(k.signed_unix)}${utcHere() ? " UTC" : ""}` : tr("Signed"));
  if (k.today === "OTHER") return h("span.mark", icon("ring"), tr("Signed another result"));
  if (k.today === "MISSED") return h("span.mark.calm", icon("ring"), tr("Didn't sign"));
  // On the chain's list, not on this computer's own (rc.26): nothing of
  // its day is held here.
  if (k.chain_only && !k.own) return h("span.mark.calm", icon("clock"), tr("Not known here"));
  // Signing closed and no final certificate of the day is here yet, so
  // whether it signed isn't known here (rc.26, audit row 5: a computer
  // started after the close said every validator "Didn't sign").
  if (k.today === "NOT_KNOWN") return h("span.mark.calm", icon("clock"), tr("Not known here yet"));
  return h("span.mark.calm", icon("clock"), tr("Not yet"));
}

// Days signed of the last n, over the days this validator holds signers of.
// The days a key signed, said since the network's first day while the 30
// days the node counts reach back to it (rc.8: "how many times it
// has validated"), else "in 30 days".
function sinceWords(S, mem) {
  const d1 = V.networkFirstDay(S);
  return d1 != null && mem.cycle_day - 30 <= d1 ? `since ${dayDate(d1)}` : "in 30 days";
}
// The days it signed of the last n, counted only over the days whose final
// certificate's signers this computer holds (rc.26: a day it doesn't
// know, because it was off or installed since, is never a miss and never
// counted): "6 of 7"; with days not known here, "4 of 4 known", and in full
// as Keys says it, "4 of 4 known days signed, 3 not known here"; "Not known
// here" with none known. Only the days it could have signed count
// (rc.9: a validator that started today showed "0 of 3"): from
// MemberMachine.listed_from on. Null with no day to count.
export function daysOf(k, n) {
  const signed = (n === 7 ? k.signed_7 : k.signed_30) || 0;
  const known = (n === 7 ? k.known_7 : k.known_30) || 0;
  const unknown = (n === 7 ? k.unknown_7 : k.unknown_30) || 0;
  if (!known) return unknown ? { text: "Not known here", full: `${plural(unknown, "day")} not known here`, known, unknown } : null;
  if (!unknown) return { text: `${signed} of ${known}`, full: `${signed} of ${known}`, known, unknown };
  return { text: `${signed} of ${known} known`, full: `${signed} of ${known} known ${known === 1 ? "day" : "days"} signed, ${unknown} not known here`, known, unknown };
}
// A count of days in a cell: the short words, and on hover the full ones;
// a screen reader hears how many aren't known.
const daysCell = (d) => (d.known && d.unknown ? h("span", { title: d.full }, d.text, h("span.vh", `, ${d.unknown} not known here`)) : d.full === d.text ? d.text : h("span", { title: d.full }, d.text));
// "Last 7 days" on a validator's row: its first day said as such.
function lastWeek(mem, k) {
  if (k.listed_from != null && k.listed_from === mem.cycle_day) return "First day";
  if (k.chain_only && !k.own) return "Not known here";
  const d = daysOf(k, 7);
  return d ? daysCell(d) : "–";
}

// The release a validator runs, short, as its newest signed report names
// it (MemberReport.software): "rc.8" for 0.1.0-rc.8, "development" for a
// development build; null when no report or release list names it.
// A validator's release chip says where it comes from (rc.10:
// a tester took a chip that hadn't changed after an update for a refresh
// bug): its newest daily report, "rc.9 in its report of Fri 6 Nov".
export function vtagTitle(r) {
  const v = versionShort(r && r.software);
  if (!v) return null;
  return r.cycle_day ? tr`${v} in its report of ${dayDate(r.cycle_day)}` : tr`${v} in its newest report`;
}
// The line under the list says where the chips come from when a chip may
// lag (rc.10): this computer runs another release than its
// newest report names, so it updated since its last signature; or the list
// shows more than one release, an update under way. Counted apart from the
// page's words while it shows (budgets.mjs EXEMPT "release-line").
export function releaseLineDue(S, accounts) {
  const run = V.runningVersion(S);
  const seen = new Set();
  let lag = false;
  for (const a of accounts || []) for (const k of a.machines || []) {
    const v = k.report && k.report.software;
    if (!v) continue;
    seen.add(v);
    if (k.own && run && v !== run) lag = true;
  }
  return lag || seen.size > 1;
}
export function versionShort(sw) {
  if (!sw) return null;
  const m = /^\d+\.\d+\.\d+-(.+)$/.exec(sw);
  return m ? m[1] : sw;
}
// A release's order: 0.1.0 after 0.1.0-rc.14 after 0.1.0-rc.9, as the
// release list orders them (releases/src/version.rs). [major, minor, patch,
// final, rc], or null for a name that is no release ("development").
export function releaseOrder(sw) {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$/.exec(String(sw || ""));
  return m ? [+m[1], +m[2], +m[3], m[4] == null ? 1 : 0, m[4] == null ? 0 : +m[4]] : null;
}
// a before b: -1; null for a name that is no release.
export function releaseCmp(a, b) {
  const x = releaseOrder(a), y = releaseOrder(b);
  if (!x || !y) return null;
  for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}
// The day's validating TDH by release (rc.9: how much TDH has moved
// to a new release before a switch), from each validator's newest signed
// report: one row each, newest first (rc.15), then any build that is
// no release, then the validators whose report names none. Each row: its
// name, its share of validating TDH, its validators, and whether the
// release list holds it below its min_supported.
export function versionShares(mem, minSupported = null) {
  if (!mem) return [];
  const by = new Map();
  let none = 0, noneN = 0, all = 0;
  for (const a of mem.accounts) for (const k of a.machines) {
    const sw = k.report && k.report.software;
    if (sw) {
      const x = by.get(sw) || { w: 0, n: 0 };
      by.set(sw, { w: x.w + k.weight, n: x.n + 1 });
    } else {
      none += k.weight;
      noneN++;
    }
    all += k.weight;
  }
  // Of the day's validating TDH: the roster's weights, which add up to W.
  if (!all) return [];
  const out = [...by.entries()].map(([sw, x]) => ({ v: versionShort(sw), sw, share: x.w / all, n: x.n, below: !!minSupported && releaseCmp(sw, minSupported) === -1 }));
  // A short rc label can name more than one release. Keep the compact
  // label when unique, otherwise show the full release on each such row.
  const labels = new Map();
  for (const r of out) labels.set(r.v, (labels.get(r.v) || 0) + 1);
  for (const r of out) if (labels.get(r.v) > 1) r.v = r.sw;
  out.sort((a, b) => {
    const c = releaseCmp(b.sw, a.sw);
    if (c != null) return c;
    if (releaseOrder(a.sw) && !releaseOrder(b.sw)) return -1;
    if (!releaseOrder(a.sw) && releaseOrder(b.sw)) return 1;
    return a.sw < b.sw ? -1 : a.sw > b.sw ? 1 : 0;
  });
  const rows = none > 0 ? [...out, { v: null, sw: null, share: none / all, n: noneN, below: false }] : out;
  // Whole percents that add up to 100, each on one line in its column
  // (rc.18: "under 1%" took two): "<1%" for a sliver, and ">99%" for all
  // but a sliver, never 100% beside it.
  const pcts = wholePcts(rows.map((r) => r.share));
  return rows.map((r, i) => ({ ...r, pct: r.share > 0 && pcts[i] === 0 ? "<1%" : pcts[i] === 100 && r.share < 1 ? ">99%" : `${pcts[i]}%` }));
}
// Whole percents of shares that add up to 1, adding up to 100
// (rc.15: 73% + 16% + 10% + 2% made 101%): each share's whole part, then
// one more for the largest remainders, the earlier row first on a tie,
// until they reach 100.
export function wholePcts(shares) {
  const raw = shares.map((x) => x * 100);
  const out = raw.map((x) => Math.floor(x));
  let left = 100 - out.reduce((a, b) => a + b, 0);
  const order = raw.map((x, i) => [x - Math.floor(x), i]).sort((a, b) => b[0] - a[0] || a[1] - b[1]);
  for (const [, i] of order) {
    if (left <= 0) break;
    out[i]++;
    left--;
  }
  return out;
}

// Validators by version (rc.15, as What they run; rc.18: that
// heading was "LLM-slop"): the validating TDH by release, one row per
// release, newest first, with its share of the TDH and its validators in
// two labelled columns. The lead line names the newest release and says
// where the figures come from: each validator's last daily report, so an
// update shows the next day (rc.18: "Under 1% runs the newest release"
// read as alarming the day it came out). Only the reports' figures:
// nothing new is fetched, and the release list is the one this validator
// holds.
// Whether it shows: while this validator holds the history, with a report
// that names a release (while it downloads, Validators by location folds
// and this waits).
export function runsShow(S, mem) {
  return V.historyHeld(S.status) && versionShares(mem).some((r) => r.v);
}
// A share on a bar whose track stays quiet: the track a hairline, the
// share drawn over it, and any share above zero at least a dot (rc.18: a
// sliver drew nothing). No viewBox, so the dot keeps its size at any
// width.
function runBar(share, dim) {
  const x = Math.max(0, Math.min(1, share));
  return svg("svg", { class: `rbar${dim ? " dim" : ""}`, "aria-hidden": "true" },
    svg("rect", { class: "rbar-t", x: 0, y: 3.5, width: "100%", height: 1, rx: 0.5 }),
    x > 0 ? svg("rect", { class: "rbar-v", x: 0, y: 1, width: `${(x * 100).toFixed(2)}%`, height: 6, rx: 3 }) : null,
    x > 0 ? svg("rect", { class: "rbar-v", x: 0, y: 1, width: 6, height: 6, rx: 3 }) : null);
}
// The day of the newest daily report the counts come from (rc.24, the wave,
// 17 Nov: "only 5 validators on rc.21" while ~96% of connected peers ran
// it): the newest MemberReport.cycle_day that names a release. Each
// validator counts by its own newest report, which can be older. null with
// none.
export function reportDay(mem) {
  let d = null;
  for (const a of (mem && mem.accounts) || []) for (const k of a.machines || []) {
    const r = k.report;
    if (r && r.software && r.cycle_day != null && (d == null || r.cycle_day > d)) d = r.cycle_day;
  }
  return d;
}
// Where the counts come from, and the newest report's day: "From each
// validator's last daily report, the newest from Wed 18 Nov, so updates
// show the next day." The day alone, no time: the reports' day is a UTC
// day, and a time in this computer's zone can fall on another day (review,
// 18 Nov: "Wed 18 Nov, about 19:15 your time" is Tue in New York).
export function reportsAsOf(mem) {
  const d = reportDay(mem);
  return `From each validator's last daily report${d == null ? "" : `, the newest from ${dayDate(d)}`}, so updates show the next day.`;
}
// The live count beside it (rc.24): the validators connected to this
// computer now that say their release in their agent (GET /status
// `net.peer_agents`, "6529-validator/<release>", self-reported and
// unsigned), and how many of them run release `sw`. Other software, a
// validator before rc.9 (no release in its agent) and a peer that hasn't
// said yet aren't counted, so the figure can be below the page's peer
// count. null with none.
export function liveRuns(S, sw) {
  const ag = (S.status && S.status.net && S.status.net.peer_agents) || [];
  let all = 0, on = 0;
  for (const x of ag) {
    const m = /^6529-validator\/(.+)$/.exec(String((x && x.agent) || ""));
    if (!m) continue;
    all += Number(x.peers) || 0;
    if (sw && m[1] === sw) on += Number(x.peers) || 0;
  }
  return all ? { all, on } : null;
}
export function liveLine(S, sw) {
  const L = sw ? liveRuns(S, sw) : null;
  if (!L) return null;
  const v = versionShort(sw);
  if (L.all === 1) return tr`The one validator connected now that says its release ${L.on ? "runs" : "doesn't run"} ${v}.`;
  return tr`Of the ${fmt(L.all)} validators connected now that say their release, ${L.on ? fmt(L.on) : "none"} ${L.on === 1 ? "runs" : "run"} ${v}.`;
}
function whatTheyRun(S, mem) {
  if (!runsShow(S, mem)) return null;
  const u = V.updateView(S);
  const rows = versionShares(mem, (u && u.min_supported) || null);
  // The list's newest; with no list held, the newest release reported.
  const top = rows.find((r) => releaseOrder(r.sw));
  const newest = u && u.latest ? `Newest: ${versionShort(u.latest)}. ` : top ? `Newest reported: ${top.v}. ` : "";
  // Without the chain's roster the rows are this computer's own list's
  // (rc.26), said in the lead as the location card says it.
  const lead = `${newest}${reportsAsOf(mem)}${mem.chain ? "" : " The counts are of the validators known here."}`;
  // the newest release among the peers connected now, beside the reports'
  const live = liveLine(S, (u && u.latest) || (top && top.sw) || null);
  const min = u && u.min_supported ? versionShort(u.min_supported) : null;
  // Each figure's name once over its column; a screen reader and copied
  // text keep it with the figure ("91% of the TDH", "231 validators").
  const li = (r) => h("li", { class: r.v ? null : "dimrow" },
    // A validator whose release isn't known here: no report of it has
    // reached this computer, or its report names a release this
    // computer's list doesn't (rc.26: never "Not reported").
    h("span.cn", r.v || tr("Not known here"), r.below ? [" ", h("span.below", { title: tr`Older than ${min}, the oldest release 6529's list still supports` }, tr("below minimum"))] : null),
    runBar(r.share, !r.v),
    h("b", r.pct, h("span.vh", tr(" of the TDH"))),
    h("span.vn", fmt(r.n), h("span.vh", r.n === 1 ? tr(" validator") : tr(" validators"))));
  return h("section.section", h("h2.sechead", tr("Validators by version")),
    h("section.card.runs.mt12", { "aria-label": tr("Validating TDH and validators by version") },
      h("p.small.runlead", lead),
      live ? h("p.small.runlive.mt8", live) : null,
      h("div.mt16", { "data-words": "data" },
        h("div.vrhead", { "aria-hidden": "true" }, h("span"), h("span"), h("span.num", "TDH"), h("span.num", tr("Validators"))),
        h("ul.counts.vcounts", rows.map(li)))));
}

// The software and how it read Ethereum, in words. The key is on the
// row itself; the day it started signing is here only where the row has
// no room for its column (the CSS shows .mdsince then).
const SOURCE = { OWN_NODE: "Its own Ethereum node", VERIFIED: "Public servers, checked" };
function details(S, O, mem, k) {
  const r = k.report;
  const row = (t, v, cls = "") => h(`div.mdrow${cls}`, h("dt", t), h("dd", v));
  // With no report of it here, its rows say so, never that it left
  // something out (rc.26: reports come by gossip only, so a computer that
  // was off or is new holds none of some validators).
  const said = (v) => v || (r ? "Its report doesn't say" : "Not known here");
  return h("dl.mdetail",
    row(tr("Software"), r ? r.software ? r.software === "development" ? tr("A development build") : r.software : tr("A release this validator's list doesn't name") : tr("Not known here")),
    row(tr("Ethereum"), said(r && r.source_class ? SOURCE[r.source_class] || r.source_class : null)),
    row(tr("Signing since"), sinceOf(k), ".mdsince"),
    row(tr("Last signed"), lastSignedOf(k)),
    // Where it runs, and who says so (B78: worked out here, or declared).
    row(tr("Where"), said(addressPlace(k) ? `${k.place}, from its address as ${O.this} sees it` : placeOf(r) ? `${placeOf(r)}, as its report says` : null)),
    row(tr("Connection"), k.own ? tr`This is ${O.this}` : k.chain_only ? tr("Not known here") : k.link ? tr`Connected to ${O.this}, ${k.link === "TOR" ? "through Tor" : k.link === "DIRECT" ? "direct" : k.link === "RELAY" ? "through a relay" : "on your local network"}` : tr`Not connected to ${O.this}`),
    row(tr("Newest report"), r ? dayDate(r.cycle_day) : tr`None has reached ${O.this} yet`));
}
// The first day it signed (rc.26, audit row 3): plainly only where that is
// its first signature (MemberMachine.first_signed_sure); else this computer
// knows only that it signed then, not whether it signed before (it was off,
// or installed since), so "On or before" the day. With no signature here,
// "Not yet" only where every day it could sign is known here.
export function sinceOf(k) {
  if (k.first_signed_day == null) return k.unknown_after_last === 0 ? "Not yet" : "Not known here";
  return k.first_signed_sure ? dayDate(k.first_signed_day) : `On or before ${dayDate(k.first_signed_day)}`;
}
// The newest day it signed as far as this computer knows (rc.26): the days
// after it that aren't known here said beside it, as it may have signed on
// one of them; with none, as "Signing since" says.
export function lastSignedOf(k) {
  const u = k.unknown_after_last;
  if (k.last_signed_day == null) return u === 0 ? "Not yet" : "Not known here";
  return u ? `${dayDate(k.last_signed_day)}; ${plural(u, "later day")} not known here` : dayDate(k.last_signed_day);
}
// A share in the Weight column, on one line: "<0.1%" for a sliver.
const weightOf = (x) => share(x).replace(/^under /, "<");
// A column's name with its figure: for a screen reader and copied text on
// a wide screen, and in plain view on a phone, which has no columns.
const colName = (t) => h("span.nunit", t);
// The counted TDH: exact in its column, short on a phone, where the row
// has no room for eight digits and its name (the CSS shows one of the two).
const tdhFig = (n) => [h("span.tfull", fmt(n)), h("span.tshort", tdhShort(n))];
// The limit on one account's share (P53 §6.3), said where it cut an
// account: its TDH before the limit, under its name (rc.18: the column
// shows the counted TDH, and a phone has no hover).
const capLine = (a) => (a.tdh > a.weight ? h("div.sub.mcap", tdhFig(a.tdh), " TDH before the 19.99% limit") : null);

// One account in the validators' table (rc.9: "show visually that
// my 4 validators are linked to one account"; rc.18: "the alignment, font
// and white space can improve"). Every figure in its column on the row's
// first line. An account with one validator is one row: its address, and
// under it where the validator runs, its release and its key, so no figure
// shows twice. With two or more, a quiet row of the account's address and
// totals, then its validators under it on a tree's line, each named by
// where it runs. The holder's account is outlined in the accent; this
// computer's row keeps its own mark inside it.
function accountCard(S, A, O, mem, a, open) {
  const w = mem.w || 1;
  const n = a.machines.length;
  const addr = h("b.mono.maddr", { title: a.wallet }, short(a.wallet));
  const rows = a.machines.map((k) => validatorRow(S, A, O, mem, a, k, open, n === 1 ? { addr } : null));
  // A space before each chip and count, so copied text and a screen reader
  // keep the words apart.
  const head = n === 1 ? null : h("div.acct.mline",
    h("div.mwho", h("div.vname", addr, a.own ? [" ", h("span.tag.you.mtag", tr("Your identity"))] : null, " ", h("span.mcount", plural(n, "validator"))), capLine(a)),
    h("div.num.mw", colName("Weight: "), h("b", weightOf(a.weight / w))),
    h("div.num.mtdh", colName("Counted TDH: "), tdhFig(a.weight)));
  return h("li", { class: `acard${a.own ? " own" : ""}${n > 1 ? " many" : " one"}` }, head, h("ul.mtree", { "aria-label": tr`Validators of ${short(a.wallet)}` }, rows));
}

// One validator's row. `one`: its account's only validator, so the row
// leads with the account's address and puts where it runs under it.
function validatorRow(S, A, O, mem, a, k, open, one) {
  const w = mem.w || 1;
  const isOpen = open.has(k.key_id);
  // With no place: its report leaves it out, or no report of it has
  // reached this computer (rc.26: not one "Place not known yet" for both).
  const place = whereOf(k) || (k.report ? "Doesn't say where" : "No report here yet");
  const id = `md-${k.code}`;
  const v = versionShort(k.report && k.report.software);
  const toggle = h("button.mopen", { type: "button", "aria-expanded": isOpen ? "true" : "false", "aria-controls": id, "aria-label": tr`${isOpen ? "Hide" : "Show"} details of validator ${k.code}`, onclick: () => { if (open.has(k.key_id)) open.delete(k.key_id); else open.add(k.key_id); A.rerender(); } }, h("span", { class: isOpen ? "chev up" : "chev", "aria-hidden": "true" }));
  // This computer's mark; on an account's only row, the holder's.
  const mark = k.own ? h("span.tag.you.mtag", O.This) : one && a.own ? h("span.tag.you.mtag", tr("Your identity")) : null;
  // Where it runs, in one style wherever it shows (rc.18): the name of a
  // validator in a group, or, on an account's only row, first on the line
  // under its address. Then in grey the release its newest report names
  // and its key. A phone puts the place on a line of its own, so no line
  // ends on a dot; a dot stays with the word after it.
  const placeEl = h("span.vplace", place);
  const meta = [one ? placeEl : null, v ? h("span.vtag", { title: vtagTitle(k.report) }, v) : null, h("span.mono.kcode", k.code)].filter(Boolean);
  return h("li", { class: k.own ? "mrow own" : "mrow" }, h("div.mbody",
    h("div.mline",
      h("div.mwho", h("div.vname", one ? one.addr : placeEl, mark ? [" ", mark] : null), h("div.sub", meta.flatMap((x, i) => (i ? [h("span.msep", " ·\u00a0"), x] : [x]))), one ? capLine(a) : null),
      h("div.num.mw", colName("Weight: "), h("b", weightOf(k.weight / w))),
      h("div.num.mtdh", colName("Counted TDH: "), tdhFig(k.weight)),
      h("div.msince", colName("Signing since "), sinceOf(k)),
      // Two columns on a wide screen; one line under the figures on a
      // phone, today's mark first (the CSS's .mstate).
      h("div.mstate", h("div.mdays", colName("Last 7 days: "), lastWeek(mem, k)), h("div.mtoday", todayMark(k, O))),
      h("div.mbtn", toggle)),
    isOpen ? h("div.mmore", { id }, details(S, O, mem, k)) : null));
}

// This computer's key when it isn't on the day's roster: when it starts.
function notListedYet(S, O, mem) {
  const me = (S.status.keys || [])[0];
  if (!me) return null;
  const listed = machinesOf(mem).some((k) => k.own);
  if (listed) return null;
  if (me.standing === "AUTHORIZED_LATER" && me.counts_from_day != null) return tr`${O.This}'s key is authorized from ${dayDate(me.counts_from_day)}, so it isn't on this day's list yet.`;
  return null;
}

// The accounts shown before Show all.
const FIRST = 10;
// Tomorrow's accounts: the wallet (whole on hover), its validators and TDH
// for the day, and the days it signed, from today's list where it is on
// it: in columns as today's table has them (rc.18), their names once
// above. A phone has no columns, so the words a column's name carries are
// on each row there (.nunit; on a wide screen only a screen reader and
// copied text have them). `mem`: this computer's own list, of any day.
// rc.26, one rule for every path (a chain roster taken or not, an older
// node's 404, a chain catching up, no own list): "Not signed yet" only
// where the own list holds the account and no signature of it; an account
// it doesn't hold, by wallet (an identity included), is "Not known here".
function nextTable(S, mem, list) {
  const known = new Map((mem ? mem.accounts : []).map((a) => [a.wallet.toLowerCase(), a]));
  const mine = ownWallets(S, mem);
  const since = mem ? sinceWords(S, mem) : null;
  const unit = (t) => h("span.nunit", t);
  const rows = list.map((n) => {
    const w = n.wallet.toLowerCase();
    const a = known.get(w);
    const k = a ? [...a.machines].sort((x, y) => y.signed_30 - x.signed_30)[0] : null;
    const d = k ? daysOf(k, 30) : null;
    const unknown = !a || a.machines.every((x) => x.chain_only);
    const own = (a && a.own) || mine.has(w);
    // Its days counted over the days known here (rc.26); none known, said so.
    return h("li", { class: own ? "nrow own" : "nrow" },
      h("div.nwho", h("b.mono.maddr", { title: n.wallet }, short(n.wallet)), own ? [" ", h("span.tag.you.mtag", tr("Your identity"))] : null),
      h("div.num.nkeys", fmt(n.keys), unit(n.keys === 1 ? " validator" : " validators")),
      h("div.num.ntdh", fmt(n.tdh), unit(" TDH")),
      h("div.ndays", unknown ? tr("Not known here") : !d ? tr("Not signed yet") : !d.known ? h("span", { title: d.full }, d.text)
        : h("span", d.unknown ? { title: d.full } : {}, unit("Signed "), d.text, unit(` days ${since}`), d.unknown ? h("span.vh", `, ${d.unknown} not known here`) : null)));
  });
  return [h("div.vcols.ncols", h("span", tr("Identity")), h("span.num", tr("Validators")), h("span.num", "TDH"), h("span", !since ? tr("Days signed") : /^since /.test(since) ? tr`Days signed ${since}` : tr("Days signed in the last 30"))), h("ul.nlist", rows)];
}
// A list's first 10 by weight, then all of it in place (S.validatorsAll,
// kept across the node's answers), with a filter by address above it
// (S.validatorsQ) beside how many accounts and validators it holds: the
// rows to build, the tools above, the full-width Show control and the line
// for a filter that matches nothing. `keys`: an entry's validators;
// `known`: whose list it is, said after its count (" known here", rc.26:
// a list of the accounts this computer could check, not the network's).
function listShown(S, A, list, keys, known = "") {
  const all = !!S.validatorsAll;
  const many = list.length > FIRST;
  const q = many ? String(S.validatorsQ || "").trim().toLowerCase().replace(/^0x/, "") : "";
  const shown = q ? list.filter((a) => a.wallet.toLowerCase().replace(/^0x/, "").includes(q)) : all ? list : list.slice(0, FIRST);
  const count = h("span.cap.vcount", `${plural(list.length, "identity", "identities")} · ${plural(list.reduce((t, a) => t + keys(a), 0), "validator")}${known}`);
  const tools = h("div.vtools.mt12", count,
    many ? h("input#vfilter.input.vfilter", { type: "search", spellcheck: "false", autocomplete: "off", "aria-label": tr("Filter the validators by address"), placeholder: tr("Filter by address"), value: S.validatorsQ || "",
      oninput: (e) => { S.validatorsQ = e.target.value; A.rerender(); } }) : null);
  const more = many && !q ? h("div.mt12.vmore",
    h("button.btn.btn-sm.btn-ghost.vmorebtn", { type: "button", "aria-expanded": all ? "true" : "false", onclick: () => { S.validatorsAll = !all; A.rerender(); } }, all ? tr`Show the first ${FIRST}` : tr`Show the other ${plural(list.length - FIRST, "identity", "identities")}`)) : null;
  const none = q && !shown.length ? h("p.small.mt12", tr("No address in the list has those characters.")) : null;
  return { shown, tools, more, none };
}
// The columns' meaning on demand (rc.10: the page's words within 160).
// rc.26: what "Not known here" and "On or before" mean, in place of how a
// signature travels (neither was explained).
export const COLUMNS_HOW = "Weight is each validator's part of the counted TDH. Not yet: off or joining. Not known here: this computer has no final certificate of the day. On or before: it may have signed earlier.";
// From the chain's roster a row can also be a validator this computer holds
// no record of at all (rc.26), so "Not known here" says both (35 words).
export const COLUMNS_HOW_CHAIN = "Weight is each validator's part of the counted TDH. Not yet: off or joining. Not known here: this computer has no record of that day or validator. On or before: it may have signed earlier.";
function whoTakesPart(S, A, O, mem, z, own = mem) {
  const st = S.status;
  const { reported } = daysKnown(S);
  if (!mem) {
    // Before this validator holds a roster: what peers report, and which
    // keys have reached it (one list, of keys).
    const rep = [...reported.values()].sort((a, b) => b.cycle_day - a.cycle_day)[0] || null;
    const latest = [...daysKnown(S).checked.values()].sort((a, b) => b.cycle_day - a.cycle_day)[0] || null;
    const body = rep ? [h("div.num.num-m", plural(rep.signing_accounts, "identity", "identities")),
      h("p.small.mt8", tr`Signed ${dayDate(rep.cycle_day)}, as ${plural(rep.reported_by || 1, "validator")} report${(rep.reported_by || 1) === 1 ? "s" : ""}. ${O.This} lists each identity and validator once it has checked a day.`)]
      : latest ? [h("div.num.num-m", plural(latest.signing_accounts, "identity", "identities")), h("p.small.mt8", tr`Signed ${dayDate(latest.cycle_day)}. ${O.This} lists each validator once it holds the day's list of keys.`)]
        : [h("p.small", tr`${O.This} lists each identity and validator once it has checked a day.`)];
    // Tomorrow's, which the node resolves before it holds today's roster
    // (a joiner), with the same first 10, Show all and filter.
    const next = (S.network && S.network.next_members) || [];
    const tl = next.length ? listShown(S, A, next, (n) => n.keys, " known here") : null;
    return h("section.section", { id: "who" }, h("h2.sechead", tr("The validators")), h("div.card.mt12", body),
      tl ? h("div.card.tight.mt12.mcard", h("span.label", tr("Tomorrow")), tl.tools,
        h("div.ntable.mt8", { "data-words": "data" }, nextTable(S, null, tl.shown)),
        tl.none, tl.more) : null);
  }
  S.netOpen = S.netOpen || new Set();
  const desc = S.netSort !== "asc";
  const accounts = [...mem.accounts].sort((a, b) => (desc ? b.weight - a.weight : a.weight - b.weight)).map((a) => ({ ...a, machines: [...a.machines].sort((x, y) => (desc ? y.weight - x.weight : x.weight - y.weight)) }));
  const sortBtn = h("button.thsort", { type: "button", "aria-label": desc ? tr("Weight, heaviest first. Show the lightest first") : tr("Weight, lightest first. Show the heaviest first"), onclick: () => { S.netSort = desc ? "asc" : "desc"; A.rerender(); } }, tr("Weight"), h("span", { class: desc ? "chev" : "chev up", "aria-hidden": "true" }));
  const today = mem.cycle_day === st.today;
  const later = notListedYet(S, O, mem);
  // The first 10 by weight, then Show all N in place, which stays
  // open across the node's answers (rc.8: "the list can be
  // expandable, when there are hundreds it will have to be anyway"); with
  // all shown, a filter by address. Only the rows shown are built.
  // Today's or tomorrow's (rc.8: "we show addresses and TDH and
  // validates somewhere very obvious in app for tomorrow"): tomorrow's as
  // this node resolves them (NetworkView.next_members), once it has them.
  const nextList = (S.network && S.network.next_members) || [];
  const tmr = S.validatorsDay === "tomorrow" && nextList.length > 0;
  const list = tmr ? nextList : accounts;
  // Only this computer's row has a time (todayMark): the caption says
  // whose and in which zone when it shows.
  const ownTime = !tmr && accounts.some((a) => a.machines.some((k) => k.own && k.today === "SIGNED" && k.signed_unix));
  // Today's from the chain's roster is the network's (chainMembers);
  // tomorrow's, and its own list, the accounts this computer could check.
  const { shown, tools, more, none } = listShown(S, A, list, tmr ? (n) => n.keys : (a) => a.machines.length, !tmr && mem.chain ? "" : " known here");
  // The chain's validators its own list lacks, whose days aren't held here:
  // never this computer's own key, whose days its status holds (ownFacts).
  const unheld = !tmr && mem.chain ? machinesOf(mem).filter((k) => k.chain_only && !k.own).length : 0;
  // Today's or tomorrow's list: one compact pair of choices, side by side
  // at any width (rc.18: two full-width buttons on a phone read as the
  // page's main actions).
  const dayBtn = (v, t) => h("button.segbtn", { type: "button", "aria-pressed": (v === "tomorrow") === tmr ? "true" : "false", onclick: () => { S.validatorsDay = v; A.rerender(); } }, t);
  const days = nextList.length ? h("div.seg.mt12.vday", { role: "group", "aria-label": tr("Whose list") }, dayBtn("today", today ? "Today" : dayDate(mem.cycle_day)), dayBtn("tomorrow", "Tomorrow")) : null;
  return h("section.section", { id: "who" }, h("div.spread", h("h2.sechead", tr("The validators")), today ? null : h("span.cap", `${dayDate(mem.cycle_day)}, the newest day ${O.this} has checked`)),
    h("p.cap.mt4", tr("Each validator is one computer with its own key, authorized by a wallet of its identity.")),
    days,
    tools,
    // Rows of data a holder scans (docs/ui-words.md: counted apart).
    tmr ? h("div.card.vlist.mt12", { "data-words": "data" }, nextTable(S, own || (mem.chain ? null : mem), shown))
    : h("div.card.vlist.mt12", { "data-words": "data" },
      // The columns' names once, light, over every row (a phone has no
      // columns: each row names its figures).
      h("div.vcols", h("span", tr("Validator")), h("span.num", { "aria-sort": desc ? "descending" : "ascending" }, sortBtn), h("span.num", tr("Counted TDH")), h("span.csince", tr("Signing since")), h("span", tr("Last 7 days")), h("span", today ? tr("Today") : dayDate(mem.cycle_day)), h("span", h("span.vh", tr("Details")))),
      h("ul.accts", shown.map((a) => accountCard(S, A, O, mem, a, S.netOpen)))),
    none,
    more,
    unheld ? h("p.cap.mt12.chainonly", tr`The list is the 6529 chain's. ${O.This} has no record of ${unheld} of them.`) : null,
    // Where the release chips come from, under the list (rc.10)
    // Said once on the page: in Validators by version's lead line, while
    // it shows.
    !tmr && releaseLineDue(S, list) && !runsShow(S, mem) ? h("p.cap.mt12.relline", { "data-words-exempt": "release-line", "data-today": String(mem.cycle_day), "data-until": String(mem.cycle_day + 1) }, tr("Releases come from each validator’s daily report, so an update shows after its next signature.")) : null,
    later ? h("p.small.mt12.laterline", icon("info", "g dim"), h("span", later)) : null,
    // The columns' meaning on demand (rc.10: the page's words within 160;
    // the columns' names say the rest in plain view, rc.18).
    // Flush with the table's edge (its words before it end on a space).
    h("p.cap.mt12.vhow", ownTime && !utcHere() ? `${O.This}'s time is when it signed, in your time zone. ` : null, howBox(mem.chain ? COLUMNS_HOW_CHAIN : COLUMNS_HOW, "certificate", "weight", tr("What the columns mean"))));
}

// ---------------------------------------------------------------- 3. where

// Rows of a name, its bar and its count, the bar on the hairline track
// Validators by version draws (a count above zero is at least a dot).
// `scale`: the count a full bar stands for.
function countRows(pairs, scale, cls = "") {
  return h(`ul.counts${cls}`, pairs.map(([name, n, dim]) => h("li", { class: dim ? "dimrow" : null }, h("span.cn", name), runBar(n / (scale || 1), dim), h("b", fmt(n)))));
}
// The countries shown before Show all: as many rows as the longer of the
// two lists beside them, 5 to 10, so the three columns end together.
const countriesFirst = (beside) => Math.min(10, Math.max(5, beside));

// Validators by location (rc.18: "Where they run" and "Kind of place"
// were not plain words): home, office or data center; the continent; and
// the countries named, ranked. Three columns of one card, their names,
// lines and rows on shared rows, every bar out of all the validators, so
// one scale runs through the three (said under the card). A country is
// optional in a validator's report, so its column says how many named
// one. Its first rows, then all of them in place (S.countriesAll, kept
// across the node's answers).
// o.fold: while this computer downloads the history, behind its fold
// (rc.10: the joiner's Network page within 160 words; the
// reports are the newest checked day's).
// rc.26: only the validators whose daily report has reached this computer
// are counted; reports come by gossip only, so a computer that was off or
// is new holds none of some, and those are not known here, never "didn't
// say" (audit row 6). The line under the card says how many that leaves
// out; with no report here at all, the card says only that.
function whereTheyRun(S, A, O, mem, o = {}) {
  if (!mem) return null;
  const every = machinesOf(mem);
  const ks = every.filter((k) => k.report);
  const n = ks.length;
  const unheard = every.length - n;
  const head = h("h2.sechead", tr("Validators by location"));
  const wrap = (body) => (o.fold ? h("details.card.foldcard.mt32.wherefold", { "data-key": "wherefold" }, h("summary", head), body) : h("section.section", head, body));
  if (!n) return wrap(h("div.card.mt12", h("p.small", tr`No validator's daily report has reached ${O.this} yet.`)));
  const kinds = new Map(), conts = new Map(), countries = new Map();
  let noKind = 0, noCont = 0, inCountry = 0, inSpace = 0;
  for (const k of ks) {
    const r = k.report;
    const kind = r && KIND[r.infrastructure];
    if (kind) kinds.set(kind, (kinds.get(kind) || 0) + 1); else noKind++;
    if (r?.country === "XS") { inSpace++; continue; }
    const c = r && continentName(r.continent);
    if (c) conts.set(c, (conts.get(c) || 0) + 1); else noCont++;
    const ct = r && r.country && countryName(r.country);
    if (ct) { countries.set(ct, (countries.get(ct) || 0) + 1); inCountry++; }
  }
  const order = (m) => [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  // Home and office first (the copy
  // rules: home and office validators before data centers).
  const kindRows = Object.values(KIND).filter((k) => kinds.get(k)).map((k) => [k, kinds.get(k)]).concat(noKind ? [["Not reported", noKind, true]] : []);
  const contRows = order(conts).concat(inSpace ? [["Space", inSpace]] : []).concat(noCont ? [["Not reported", noCont, true]] : []);
  const named = order(countries);
  const homeLike = (kinds.get("Home") || 0) + (kinds.get("Office") || 0);
  const noneSaid = n === 1 ? "Its report doesn't say." : `None of the ${n} said which.`;
  const all = !!S.countriesAll;
  const first = countriesFirst(Math.max(kindRows.length, contRows.length));
  const many = named.length > first;
  const shown = many && !all ? named.slice(0, first) : named;
  // One column: its name, a line over its rows, the rows, and room for a
  // control under them; the three share those rows (the CSS's subgrid).
  const col = (label, line, rows, foot) => h("div.wcol", h("span.label", label), h("p.small.wline", line), h("div.wrows", { "data-words": "data" }, rows), h("div.wfoot", foot));
  // The counts' source is the help link's under the card (rc.10: the
  // caption said it again, 11 words over the page's 160).
  const body = [h("div.card.where3.mt12",
      col("Home, office or data center", homeLike ? `${homeLike} of ${n} run at home or in an office.` : kinds.size ? `None of the ${n} run at home or in an office.` : noneSaid, countRows(kindRows, n)),
      col(inSpace ? "Continent or space" : "Continent", inSpace ? tr`In space: ${inSpace} of ${n}.` : conts.size ? tr`On ${plural(conts.size, "continent")}.` : noneSaid, countRows(contRows, n)),
      col("Country", !inCountry && n > 1 ? `None of the ${n} named a country.` : inCountry === n && n > 1 ? `All ${n} named a country.` : `${inCountry} of ${n} named a country.`,
        named.length ? countRows(shown, n, ".ccounts") : null,
        many ? h("button.linkbtn.showall", { type: "button", "aria-expanded": all ? "true" : "false", onclick: () => { S.countriesAll = !all; if (A) A.rerender(); } }, all ? tr`Show the first ${first}` : tr`Show all ${named.length} countries`) : null)),
    h("p.cap.mt12", unheard ? tr`Each bar is out of the ${plural(n, "validator")} whose report has reached ${O.this}. ${unheard === 1 ? "One more has none here yet." : `${unheard} more have none here yet.`} ` : tr`Each bar is out of all ${plural(n, "validator")}${mem.chain ? "" : " known here"}. `, helpLink("privacy", "location", tr("What a validator's reports show")))];
  return wrap(body);
}

// ---------------------------------------------------------------- 4. connections

// The wallets of this computer's account: the account's own once the node
// knows them, its key's authorization, else what the members mark as its
// own; never a wallet that left the account (rc.26: an old key's
// authorization named it).
export function ownWallets(S, mem) {
  const st = S.status;
  const a = st.account;
  const w = new Set();
  if (a && a.wallets_known) for (const x of a.wallets || []) w.add(String(x).toLowerCase());
  for (const k of st.keys || []) if (k.authorized_by && !V.isDeparted(S, k.authorized_by)) w.add(k.authorized_by.toLowerCase());
  if (a && a.address) w.add(a.address.toLowerCase());
  for (const a of (mem && mem.accounts) || []) if (a.own) w.add(a.wallet.toLowerCase());
  return w;
}
function connWho(S, c, mem) {
  if (c.role === "VALIDATOR") {
    const mine = ownWallets(S, mem);
    const own = (c.accounts || []).some((a) => mine.has(a.toLowerCase()));
    // Where it runs, when this node reaches it at a hosting provider's
    // address (B78: its machine's MemberMachine.place).
    const place = machinesOf(mem).map((k) => (c.keys || []).includes(k.key_id) ? (k.report?.country === "XS" ? placeOf(k.report) : addressPlace(k)) : null).find(Boolean);
    return [h("b", tr("Validator")), h("span.sub", [own ? "Another computer of your identity" : `Identity ${(c.accounts || []).map((a) => short(a)).join(" and ")}`, place || null].filter(Boolean).join(" · "))];
  }
  // 6529's own by name (rc.8), as Who sent this computer the
  // history names them.
  if (c.role === "BOOTSTRAP") return c.built_in ? [h("b", "6529 Bootstrap"), h("span.sub", tr("In this release's list"))] : [h("b", tr("Bootstrap")), h("span.sub", tr("In your list of peers"))];
  // No role names a holder hasn't met (14 Nov: "sentries" unexplained).
  return [h("b", tr("Not known")), h("span.sub", tr("It hasn't named an identity"))];
}

function connections(S, A, O, mem) {
  const st = S.status;
  const nw = S.network || {};
  const conns = nw.connections || [];
  const noHistory = !V.historyHeld(st);
  const peers = st.net.peers;
  const need = V.peersToAsk(st);
  const blocked = V.torStuck(st);
  const li = (ok, title, sub) => h("li", { class: ok ? "done" : "wait" }, icon(ok ? "checkc" : "ring"), h("div", title, sub ? h("span.sub", sub) : null), h("span.r", ""));
  // B119: what Tor is doing, a bridge named, and off on this network by
  // the holder's choice.
  const tw = V.torWay(S);
  const torLine = blocked ? (V.torBlockedHere(st) ? li(false, tr("Tor is blocked on this network"), tw.bridges ? tr("It is trying bridges by itself. Today lists what you can do.") : tr("Bridges may help. Add them in Settings › Privacy."))
    : li(false, V.torStuckWords(st), tw.lost ? tr("It reconnects by itself.") : tw.portal ? tr("Open any web page in a browser to sign in.") : tw.proxyDown ? V.PROXY_DOWN_DO : tr("It goes on by itself once it can.")))
    : tw.direct ? li(false, tr("Not using Tor on this network"), tr("You chose it. Validators and Ethereum servers see this network's IP address."))
      : tw.relays ? li(false, tr("Peers connect through your relays"), tr("Tor didn't connect in time. The relays see this network's IP address."))
      // Its line in this card's words (rc.10: "Tor is off" twice, 18 words)
      : tw.use === "OFF" ? li(true, tr("Tor is off"), tr`${st.mode === "rack" ? tr("As usual in a data center. ") : ""}Validators and Ethereum servers see ${O.this}'s address.`)
        : tw.ready ? li(true, tw.via && tw.via !== "relays" ? tr`Private connection through Tor, by ${V.bridgeName(tw.via)}` : tr("Private connection through Tor"), tr("Validators and Ethereum servers can't see where it is."))
          : li(false, V.torNow(tw) || tr("Starting Tor"), tw.trying ? null : st.tor.progress || null);
  const none = blocked ? (V.torBlockedHere(st) ? "No validator is connected now, because Tor is blocked on this network." : `No validator is connected now. ${V.torStuckWords(st)}.`) : "No other validator connected yet";
  const list = conns.length ? h("ul.list.tight.connlist.mt12", { "aria-label": tr`Peers ${O.this} is connected to`, "data-words": "data" },
    conns.map((c) => h("li.peerrow", icon(c.link === "TOR" ? "onion" : "globe", "g dim"),
      h("div.peerwho", connWho(S, c, mem)),
      h("div.peeract", h("span.mark.calm", c.link === "TOR" ? tr("Through Tor") : c.link === "DIRECT" ? tr("Direct") : c.link === "RELAY" ? tr("Through a relay") : tr("Local")), h("span.peeraddr", { title: c.peer_id }, h("span.nw", midId(c.peer_id))))))) : null;
  return h("section.section", h("h2.sechead", tr`How ${O.this} is connected`),
    h("div.card.tight.mt12", h("ul.checks",
      // "Validators", as This computer and Settings › Peers say it
      // (14 Nov: one word for one thing); each one's role is its row's.
      li(peers >= need, peers ? tr`Connected to ${plural(peers, "validator")}.` : none, noHistory && peers < need && !blocked ? tr`It needs ${need === 2 ? "two" : "one"} to download the history.` : null),
      torLine),
      list,
      conns.length ? h("p.cap.mt12", tr("Validators with an identity prove which keys they run. The others don't say. "), howBox(tr("Computers without an authorized key don't sign the day's result. They pass on what validators send, such as signatures and the history. Signatures are public, so passing them on is safe."), "roles", null, tr("How?"))) : null,
      // One sentence with its link (14 Nov: a link alone on a line,
      // then a line saying not to use it).
      h("p.cap.mt16", h("a", { href: "/settings#peers", "data-nav": "" }, tr("Add another validator's address")), tr(" only if Today asks for one."))),
    // The Tor speed test, a card of its own under the connections; none
    // without Tor here, where it can't run.
    tw.use === "OFF" || tw.direct ? null : (() => { const t = torSpeed(S, A, O, { version: V.runningVersion(S) }); return t ? h("div.card.tight.mt12", t) : null; })());
}

// ---------------------------------------------------------------- 5. folded

// The last days, newest first, from day one (or the last 14): each a row
// linking to its certificate page; a reported day muted until checked.
function lastDays(S, lead) {
  const st = S.status;
  const now = S.now ? S.now() : st.now_unix;
  const { checked, reported } = daysKnown(S);
  const d1 = V.networkFirstDay(S);
  const known = [...checked.keys(), ...reported.keys()];
  const first = Math.max(d1 != null ? d1 : known.length ? Math.min(...known) : lead, lead - 13);
  const rows = [];
  const counts = [];
  for (let d = lead; d >= first; d--) {
    const c = checked.get(d), r = reported.get(d);
    const x = c || r;
    // The network's first day by that name (rc.8).
    const label = `${d === d1 ? "The network's first day, " : ""}${dayDate(d)}`;
    const link = h("a", { href: `/certificate/${d}`, "data-nav": "" }, h("b", label));
    if (!x) {
      const past = now >= d * DAY + 19 * 3600 + 1800;
      if (!past && d === st.today) continue;
      // A day still ahead holds nothing anywhere yet (
      // "The network's record has it" for day one, the evening before).
      if (now < d * DAY) {
        rows.push(h("tr.gap", h("td", h("b", label)), h("td", { colspan: "3" }, h("span.dim", tr`Starts at ${here(d * DAY)}`))));
        continue;
      }
      const heard = V.heardWords(V.unheldOf(S, d));
      // "held" said in words; a day before this machine
      // had the history said as joining after it ("it
      // knows day one happened but doesn't have it?").
      const why = V.notHeldWhy(S, d);
      const Me = V.machine(S).This;
      const words = /^It was signed before this validator had the network's history/.test(why)
        ? tr`${Me} joined after ${d === d1 ? "day one" : "this day"}, so it has no copy of ${d === d1 ? "day one's" : "the day's"} certificate yet.`
        : tr`${Me} doesn't have ${d === d1 ? "day one's" : "this day's"} certificate. ${why.replace(/, so it never received.*$/, ".").replace(/^This validator never received that day's certificate.$/, "The network's record has it.").replace(/this validator/g, V.machine(S).this)}`;
      rows.push(h("tr.gap", h("td", link), h("td", { colspan: "3" }, h("span.dim", `${words}${heard ? ` ${heard}.` : ""}`))));
      continue;
    }
    const fr = x.w ? x.signed_weight / x.w : 0;
    const strong = x.level === "STRONG";
    const final = V.isFinal(x) || now >= d * DAY + 19 * 3600 + 1800;
    // Agreed or not, the level on each day's certificate (
    // "Strong" on every row with no word on what else it could say).
    const word = strong ? tr("Agreed") : final ? tr("Not agreed") : tr("Not agreed yet");
    counts.push([d, x.signing_accounts]);
    // The accounts first: the network's growth reads as growth
    // (a falling percentage).
    rows.push(h("tr", { class: r ? "reported" : null },
      h("td", link, r ? [" ", h("span.tag.partial.reptag", tr("Reported"))] : null),
      h("td", plural(x.signing_accounts, "identity", "identities")),
      h("td.ph-hide", h("span", { class: `mark${strong && !r ? " ok" : ""}` }, icon(strong ? "check" : "ring"), word)),
      h("td.wcell", weightBar({ lead: fr, strong, reported: !!r }), h("span.wpct", pct(fr)))));
  }
  const firstC = counts.length ? counts[counts.length - 1] : null;
  const lastC = counts.length ? counts[0] : null;
  const growth = firstC && lastC && firstC[0] !== lastC[0] && lastC[1] > firstC[1]
    ? `${plural(firstC[1], "identity", "identities")} signed ${firstC[0] === d1 ? "day one" : dayDate(firstC[0])}. ${lastC[1]} signed ${dayDate(lastC[0])}.` : null;
  // A real heading, its caption under it (grey
  // labels smaller than the card titles, and a caption that sat apart).
  // The fixed wording, with its link to signing, once on the page
  // ("I never voted").
  // What voting means is said once, behind the link (
  // "the vote sentence twice on one page", read as an election).
  // Folded under the page since B96: the days' history is a detail of the
  // network, its members the page's subject.
  return h("div.foldpart", h("h3.foldhead", tr("The last days")), h("p.cap.mt4", tr`Identities that signed each day, and their share ${VOTED}. `, helpLink("certificate", "weight", tr("How a day is agreed"))),
    h("div.mt12", growth ? h("p.small.mb12", growth) : null, h("table.table.daystable", { "data-words": "data" },
      h("thead", h("tr", h("th", tr("Day")), h("th", tr("Identities")), h("th.ph-hide", tr("Agreed?")), h("th", tr("Signed")))),
      h("tbody", rows.length ? rows : h("tr", h("td", { colspan: "4" }, h("span.dim", tr("No day yet.")))))),
      // What the tag means; that this Mac checks it is the lede's (one sentence three times on one page).
      reported.size ? h("p.cap.mt12", tr("Reported means other validators say the day is agreed.")) : null,
      V.pastDaysHow(S)));
}

// Tomorrow's validators, at the top of Network beside today's (as said in
// the wave: "number of validators will be in RC 8"; a tester couldn't find
// it in the closed fold): what reached this computer, never a count of the
// network's (a home node's 33 read as a different number from the
// Bootstraps' 72), since no status field says its view is complete. Keys
// and accounts, once it has weights; before then keysSentLine, in the
// fold.
export function tomorrowLine(S, O) {
  const st = S.status;
  const nw = S.network || {};
  const when = V.networkFirstDay(S) === st.today + 1 ? tr("The network's first day") : tr("Tomorrow");
  if (nw.next_keys > 0 && V.hasWeights(S)) {
    const acc = nw.next_accounts > 0 ? ` from ${plural(nw.next_accounts, "identity", "identities")}` : "";
    return `${when}: ${plural(nw.next_keys, "key")}${acc} have reached ${O.this}.`;
  }
  return null;
}

// Before weights, the keys sent here, in the fold as before (views.js
// seatCounts: every key sent counts, and a key from a wallet with no TDH
// never reaches the roster, so "received authorizations", never
// "authorized"; release night's first screen is full).
function keysSentLine(S) {
  const st = S.status;
  const sc = V.seatCounts(S);
  if ((S.network || {}).next_keys > 0 && V.hasWeights(S)) return null;
  const when = V.networkFirstDay(S) === st.today + 1 ? "day one" : "tomorrow";
  return sc.keys ? tr`So far this validator has received authorizations for ${plural(sc.keys, "key")} for ${when}.` : null;
}

function folded(S, O, day) {
  const st = S.status;
  const nw = S.network || {};
  const parts = [];
  // D156: who served the history, for transparency only.
  const src = st.data.history_sources || [];
  if (src.length) {
    parts.push(h("div.foldpart", h("h3.foldhead", SOURCES_HEAD(O)), h("p.small.mt4", sourcesWords(S, O, src)), sourcesList(S, O, src, ".mt8")));
  }
  // How the signed TDH read Ethereum, on the newest checked day.
  const latest = [...daysKnown(S).checked.values()].sort((a, b) => b.cycle_day - a.cycle_day)[0] || null;
  const both = latest ? latest.weight_own_node + latest.weight_verified : 0;
  if (both && !V.isTest(S)) {
    const own = latest.weight_own_node / both;
    parts.push(h("div.foldpart", h("h3.foldhead", tr("How they read Ethereum")), split(1 - own, own),
      h("p.cap.splitlegend", h("span.lg-sw.s-a", { "aria-hidden": "true" }), tr` Public servers ${pct(1 - own, 0)}`, "  ", h("span.lg-sw.s-b", { "aria-hidden": "true" }), tr` Their own Ethereum software ${pct(own, 0)}`),
      h("p.small.mt8", tr("You don't need your own.")),
      howBox(tr`The share of the signed TDH on ${dayDate(latest.cycle_day)}, by how its validators read Ethereum. Every server answer is checked, so a bad server can slow a validator down but can't change its result.`, "ethereum", "own")));
  }
  parts.push(lastDays(S, day));
  const sent = keysSentLine(S);
  if (sent) parts.push(h("p.small.foldpart", sent));
  return h("details.card.foldcard.mt32.netfold", { "data-key": "netfold" }, h("summary", h("span.label.m0", tr("History sources and details"))), parts);
}

// How close this machine is to signing, in one card: the bar
// (B37), the count, and the step it is on, with every step on Today.
export function readyBrief(S, cls = "", o = {}) {
  const R = V.readiness(S);
  const ready = R.ready ? R.steps.find((x) => x.id === "ready") : null;
  const at = R.ready ? null : R.steps.find((x) => x.state === "now") || R.steps.find((x) => x.state !== "done" && !(x.id === "auth" && x.authorized));
  const O = V.machine(S);
  const yours = R.steps.some((x) => x.link);
  return h(`div.card.tight.readycard${cls}`, { role: "group", "aria-label": R.ready ? tr("Ready to sign") : tr("Getting ready to sign") },
    // The steps counted in words, and one bar, the step in progress's own
    // measure (rc.6: two bars of different lengths read as a
    // contradiction).
    h("div.spread", h("span.label", R.ready ? tr("Ready to sign") : tr("Getting ready to sign")), R.ready ? null : h("span.cap.readycount", tr`${R.done} of ${R.total} steps done`)),
    // Today says the rest (rc.10: Network's and Keys' words within 160).
    !R.ready && !yours ? h("p.cap.mt8", tr("The rest happens by itself.")) : null,
    ready && ready.detail && !o.noReadyDate ? h("p.small.mt12", ready.detail) : null,
    // B145: when the step last moved (a restart is said on Today).
    at ? h("p.small.mt12", h("b", at.title), at.detail || at.fresh ? h("span.sub", [at.detail, at.state === "now" ? at.fresh : null].filter(Boolean).join(" ")) : null, at.state === "now" && at.pct != null ? bar(at.pct, "mt8") : at.state === "now" && at.working ? working("mt8") : null) : null,
    h("a.more.mt12", { href: "/", "data-nav": "" }, h("span", tr("See every step on Today")), icon("arrow", "")));
}

export function network(S, A) {
  const st = S.status;
  const O = V.machine(S);
  if (A && S.session && S.session.mode === "node") loadPeers(S, A);
  const nw = S.network || {};
  const mem = nw.members && nw.members.accounts && nw.members.accounts.length ? nw.members : null;
  const day = mem ? mem.cycle_day : leadDay(S);
  const m = V.dayMeterModel(S, O, day, { size: 420, phone: 330 });
  const z = sizeOf(S, O, mem, m);
  // rc.26: the validators and accounts from the chain's roster where it
  // holds today's, with or without an own list, its facts joined where it
  // is of the same day; the day's TDH card stays the daily vote's, on its
  // own list.
  const cr = chainRosterOf(S);
  const list = cr ? chainMembers(S, mem, cr) : mem;
  const behind = chainBehind(S, mem);
  const head = mem ? sizeHead(S, O, mem, z, m, cr) : cr ? chainHead(S, O, m, cr) : netHead(S, O, m);
  const h1 = head.h1;
  const noHistory = !V.historyHeld(st);
  const c = z.c;
  const final = c && V.isFinal(c);
  const joining = !!mem && (mem.cycle_day < st.today || noHistory);
  // With today's chain roster the headline and the list are today's, so
  // the eyebrow is too; the day's figures and tiles of an older day say so
  // under the tiles (joinline), never in the eyebrow (rc.26).
  const headDay = cr ? st.today : day;
  const older = !!cr && day !== st.today;
  const eyebrow = [h("span.label", tr`The network · ${dayDate(headDay)}`), older ? null : m.reported && !mem ? h("span.tag.partial", tr("Reported")) : joining ? h("span.tag.partial", tr("Newest checked day")) : final ? h("span.tag.final", tr("Final")) : null, V.dayTag(S, headDay)];
  // No getting-ready card here (rc.10): Today has every
  // step, and the line under the headline says it is downloading.
  // The figures only where they are known: never 0% beside a day peers
  // call agreed (a day only heard of has no certificate here).
  const showSize = !!mem || (!!c && !m.heard && m.mode !== "connecting" && meterTotals(m).w > 0);
  const tomorrow = tomorrowLine(S, O);
  // The network's health (rc.18: "accounts, validators and TDH
  // signing are important network health stats, should have a high-level
  // position not hidden in history"): its tiles under the headline, and on
  // a phone above the lede (the CSS's .nethead), so they are the first
  // screen's picture.
  const now = S.now ? S.now() : st.now_unix;
  // Open until the day is final (19:30 UTC, or its certificate says so),
  // as the size card's line under its figures says (views.js finalNow).
  const dayFinal = c ? V.finalNow(S, c) : now >= day * DAY + 19 * 3600 + 1800;
  // The chain's roster's size where it is of the day the tiles lead with.
  const size = cr && cr.day === day ? { accounts: cr.accounts, validators: cr.validators } : null;
  const health = (() => { const { checked, reported } = daysKnown(S); return healthBlock(healthModel(checked, reported, day, V.networkFirstDay(S), st.today, S.chain, !dayFinal, size), O.this); })();
  // With the tiles, the lede says only what they don't (rc.18 review): with
  // the day's members, whether it is agreed; without them the headline says
  // that already, and a lede that only counts who signed goes.
  const lede = !health ? head.lede : mem ? head.short : head.counts ? null : head.lede;
  const main = mainOf(
    h("div.nethead",
      h("div.pagehead", h("div", { "data-answer": "" }, h("div.eyebrow1", eyebrow), h("h1.display.mt12", h1), lede ? h("p.lede", lede) : null)),
      health,
      // Tomorrow's count under today's, after the tiles
      // at every width, as on a phone (rc.18 review: between the lede and
      // the tiles it belonged to neither).
      tomorrow ? h("p.small.mt16.tomorrowline", tomorrow) : null,
      joining ? h("p.small.mt12.joinline", icon("info", "g dim"), h("span", tr`${O.This} is still downloading the network's history, so ${older ? "the day's figures are of" : "it shows"} ${dayDate(mem.cycle_day)}, the newest day it has checked.`)) : null,
      // The chain's roster isn't today's yet: the counts are its own list's,
      // said so, never an older day's from the chain (rc.26); catching up
      // only while the chain says so.
      behind && !joining ? h("p.small.mt12.netchainline", icon("info", "g dim"), h("span", tr`${behind === "catching_up" ? tr`The 6529 chain on ${O.this} is catching up.` : tr("The 6529 chain here has no block of today yet.")} Until then, the counts are of the validators known here.`)) : null),
    // The validators first (rc.8: "somewhere very obvious"), then
    // the day's figures.
    whoTakesPart(S, A, O, list, z, mem),
    showSize ? sizeCard(S, O, mem, z, m, cr) : null,
    whatTheyRun(S, list),
    whereTheyRun(S, A, O, list, { fold: noHistory }),
    connections(S, A, O, list),
    folded(S, O, day));
  return { top: { on: "network" }, main, tab: "network", title: tr("Network") };
}
