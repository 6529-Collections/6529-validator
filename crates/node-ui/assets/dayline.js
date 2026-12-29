import { tr } from "./language.js";
// The day's TDH on the 6529 chain (rc.25, rule version 5): one line of the
// day's steps, computed, signed, applied (passing the bar on the way) and
// final, drawn on Today under the ring and in Chain's own card under the
// slots (14 Nov: one graphic explains the state). The first two are
// this validator's part, the last two the chain's; a day applies by the
// network's weight whether or not this validator took part, so each step
// has its own state. Every figure
// is the node's: GET /api/v1/chain/days (node-api chain::days).
//
// Before the rule version that agrees days on the chain is in force
// (`active` false), or from a node without the route, nothing is drawn,
// and the pages are what they were before it.

import { h, s, dayDate, howBox, DAY } from "./lib.js";

const n = (x) => Number(x).toLocaleString("en-US");

// The step names, in the page's own words: a validator signs its result
// (on the chain, an attestation), and the chain applies the day in the
// first block where the signatures pass 2/3, so the design's passing and
// applied are one step here, under way while the share grows. The design's
// names are computed, attested, passing, applied and final.
export const STEP_NAMES = ["Computed", "Signed", "Applied", "Final"];

// Thousandths of the bar a tally holds: 1,000 once passed. Weights are
// decimal strings (node-api Weight), compared without losing digits.
export function permille(t) {
  if (!t) return 0;
  if (t.passed) return 1000;
  try {
    const w = BigInt(t.weight), need = BigInt(t.needed);
    if (need <= 0n) return 0;
    if (w >= need) return 1000;
    return Number((w * 1000n) / need);
  } catch (_) { return 0; }
}

// A weight as thousandths of another, both decimal strings.
function share(part, whole) {
  try {
    const a = BigInt(part), b = BigInt(whole);
    return b > 0n ? Number((a * 1000n) / b) : 0;
  } catch (_) { return 0; }
}

const pct = (pm) => `${Math.floor(pm / 10)}%`;

// The node's day `day`, once the chain agrees days by attestation: its
// entry, or, while the node lists days but not this one yet, the day
// before anything happened. Null before the rule version, from a node
// without the route, and while nothing is listed. While the node catches
// up with the chain (`catching_up`), a day with nothing on its copy yet,
// no signature and no apply, is marked so: it may be further on the chain
// than this node has read. A day with signatures or applied reads as it
// stands on the node's copy, as `validator status` says it.
export function chainDayOf(S, day) {
  const v = S.chainDays;
  if (!v || !v.active || !Array.isArray(v.days) || !v.days.length) return null;
  const d = v.days.find((x) => x.day === day) || { day, date: null, own: { state: "waiting", root: null }, attest: { state: "none", round: null, block: null, keys: 0 }, tally: null, applied: null, final: false, disagreeing: "0", abstaining: "0", withholding: [], withholding_weight: "0" };
  return v.catching_up && !d.applied && !d.tally ? { ...d, catching_up: true } : d;
}

// Whether this computer's result is the one that passed or leads: null
// until both are known.
export function ownAgrees(d) {
  if (!d.own.root || !d.tally) return null;
  return d.own.root.toLowerCase() === String(d.tally.root).toLowerCase();
}

// The day's result on the 6529 chain, as Today's and the certificate's
// ring draw it (0.31.1; a tester on 0.31.0 saw 144.4M TDH from 100
// identities, this computer's own list, while the chain's tally was 449.47M
// of about 632.9M from 298 identities): the TDH that signed the leading
// result, the TDH that signed another, and the TDH the chain's bar is of.
// The bar is more than 2/3 of max(X, 3/4 (W - F)) of the round's roster
// (chain-exec attest.rs Bar), not of its whole W where some of W can't
// count (W - X inactive, F on its first day), so the base comes from the
// tally's own `needed`, floor(2/3 base) + 1: (needed - 1) x 3/2, which
// puts the ring's 2/3 mark on the chain's figure and makes "more than 2/3"
// (shield.js strongBy) the same as reaching `needed`. Null before the
// chain holds a tally of the day, and from a node without the route.
export function chainBar(S, day) {
  const d = chainDayOf(S, day);
  const t = d && d.tally;
  if (!t) return null;
  let weight, needed, other;
  try {
    weight = BigInt(t.weight);
    needed = BigInt(t.needed);
    other = BigInt(d.disagreeing || "0");
  } catch (_) { return null; }
  if (needed <= 0n || weight < 0n || other < 0n) return null;
  const lead = Number(weight), second = Number(other);
  const agrees = ownAgrees(d);
  return {
    day, root: t.root, round: t.round, lead, second, needed: Number(needed),
    // never less than what signed (the base is at least the weight that
    // can sign, so this only takes up the rounding)
    w: Math.max(Number(needed - 1n) * 1.5, lead + second),
    passed: !!(d.applied || t.passed),
    final: !!(d.applied && d.final),
    // this computer's keys' attestation, once a block took it
    side: d.attest.state === "included" ? (agrees === false ? "other" : "lead") : null,
  };
}

// Whether the 6529 chain decides `day` and hasn't yet (0.31.1): it agrees
// days, and lists the day with no tally of it, or the day is the next it
// applies or later. Then no page says the day is agreed by this
// computer's own certificate alone. A day before `next_day` it doesn't
// list was agreed before the list's reach: unknown here, so the pages
// keep what they hold.
export function chainPending(S, day) {
  const v = S.chainDays;
  if (!v || !v.active || !Array.isArray(v.days)) return false;
  const d = v.days.find((x) => x.day === day);
  if (d) return !d.tally && !d.applied;
  return v.next_day != null && day >= v.next_day;
}
// While the node catches up with the chain (GET /chain/days
// `catching_up`): the chain may be further on with `day` than it has read.
export const chainCatchingUp = (S, day) => !!(S.chainDays && S.chainDays.active && S.chainDays.catching_up && chainPending(S, day));

// The chain this computer runs, as GET /chain names it: its network ID and
// its first slot's start, so a relaunch (a new genesis, as the fakenet's
// within a day) is another chain.
export const chainOf = (S) => (S.chain ? `${S.chain.network_id || ""}|${S.chain.start_time ?? ""}` : null);

// The chain's roster of `day` (GET /api/v1/chain/roster), whole and of the
// chain GET /chain names now; else null. Network's counts and lists take
// today's (network.js chainRosterOf), Today's and the certificate's list
// of identities the ring's day's (0.31.1). A roster read before GET /chain
// answered names no chain, and is taken.
export function rosterOf(S, day) {
  const r = S.chainRoster;
  if (!r || !r.held || r.day !== day) return null;
  if (S.chainRosterOf && S.chain && S.chainRosterOf !== chainOf(S)) return null;
  return r.validators > 0 && Array.isArray(r.keys) && r.keys.length === r.validators ? r : null;
}

// The roster's identities, heaviest first, then by account: each key's
// weight is its part of W, so an identity's is its keys' together. An
// identity's `first` (its first day on the list, 8.1's F) and `active`
// (it signed on the chain in the past day, 8.1's X) are its keys'.
export function rosterIdentities(r) {
  const by = new Map();
  for (const k of r.keys) {
    const id = String(k.account).toLowerCase();
    const e = by.get(id) || { account: k.account, weight: 0, keys: [], first: false, active: false };
    e.weight += Number(k.weight) || 0;
    e.keys.push(String(k.key_id).toLowerCase());
    e.first = e.first || !!k.first;
    e.active = e.active || !!k.active;
    by.set(id, e);
  }
  return [...by.values()].sort((a, b) => b.weight - a.weight || (a.account < b.account ? -1 : a.account > b.account ? 1 : 0));
}

// Whether the line shows this computer's own two steps: while the chain
// still needs them for the day's result (1 Dec: "Computed: Waiting"
// beside a final day read as a fault). Once the day is final on the chain
// and this computer took no step, one line says they aren't needed.
export function ownNeeded(d) {
  if (!(d.applied && d.final)) return true;
  return d.own.state !== "waiting" || d.attest.state !== "none";
}

// The five steps' states: done, now (under way), wait (to come) or warn
// (this validator's result isn't the chain's, or it has none). A step this
// validator hasn't taken yet stays to come, however far the others are: a
// signature still counts for it until the next day applies.
export function dayModel(d, o = {}) {
  const own = d.own.state, at = d.attest.state, t = d.tally;
  const agrees = ownAgrees(d);
  const passed = !!(d.applied || (t && t.passed));
  const pm = d.applied ? 1000 : permille(t);
  const computed = own === "computed" ? (agrees === false ? "warn" : "done")
    : own === "abstain" ? "warn"
      : own === "computing" || own === "lists_wait" ? "now"
        : "wait";
  const attested = at === "included" ? (agrees === false ? "warn" : "done")
    : at === "abstain" ? "warn"
      : at === "signed" || own === "computed" ? "now"
        : "wait";
  // passed and not applied yet: the block that applies it is next
  const applied = d.applied ? "done" : t ? "now" : "wait";
  const fin = d.final && d.applied ? "done" : d.applied ? "now" : "wait";
  // The share signed so far, as the ring counts its own: of the whole (the
  // bar's base, max(X, 3/4 (W - F)), is 3/2 of the weight needed), against a
  // mark at 2/3. On Today it stays with the step's spoken label, so the page
  // never shows two percentages that look alike; Chain, with no ring,
  // shows it under the step and draws it.
  const whole = Math.floor((pm * 2) / 30);
  // What each step says under its name: a word, or a block's height.
  const subs = [
    { done: agrees === true && passed ? "Matches" : "Done", warn: own === "abstain" ? tr("Held back") : tr("Differs"), now: own === "lists_wait" ? "Needs a list" : "Computing", wait: "Waiting" }[computed],
    { done: d.attest.block != null ? `Block ${n(d.attest.block)}` : "In a block", warn: at === "abstain" ? tr("No result") : tr("Other result"), now: at === "signed" ? "Sending" : "Next", wait: "" }[attested],
    d.applied ? `Block ${n(d.applied.height)}` : !t ? "" : passed ? "Over 2/3" : o.share ? `${whole}% signed` : "Signing",
    fin === "now" ? "Soon" : "",
  ];
  const says = subs.slice();
  if (applied === "now" && !passed) says[2] = `${whole}% signed, more than 2/3 needed`;
  const states = [computed, attested, applied, fin];
  return { day: d.day, d, pm, whole, agrees, steps: STEP_NAMES.map((name, i) => ({ name, state: states[i], sub: subs[i], say: says[i] })) };
}

// The share of the bar by data source, for the passing step's bar and its
// words: each class's thousandths of the weight needed.
const CLASS_WORDS = { OWN_NODE: "from validators' own Ethereum nodes", VERIFIED: "from public servers, checked", OTHER: "from other sources" };
export function classShares(t) {
  if (!t || !Array.isArray(t.by_class)) return [];
  return t.by_class.map((c) => ({ cls: CLASS_WORDS[c.class] ? c.class : "OTHER", pm: share(c.weight, t.needed) })).filter((c) => c.pm > 0);
}

// The one sentence under the line, in the page's words: what stands now,
// never a figure the steps already show. `who` names this validator ("This
// computer", "Your validator"); `late`: the day is past the hour it
// usually applies by.
export function daySentence(m, who, late = false) {
  const d = m.d, t = d.tally, own = d.own.state, at = d.attest.state;
  const it = who.replace(/^T/, "t").replace(/^Y/, "y");
  // what this node has read may be behind the chain's
  if (d.catching_up) return tr`${who} is catching up with the chain, so the day may be further on.`;
  // what comes next, never the word under a step again
  if (own === "lists_wait") return tr`${who} signs once it has ${dayDate(d.day - 1)}'s list.`;
  if (m.agrees === false) return d.applied ? tr`The chain applied another result, and ${it} follows it.` : tr("Another result leads on the chain so far.");
  if (own === "abstain") return d.applied ? tr`The chain applied the day without ${it}.` : tr`${who} has no result to sign for this day.`;
  if (d.applied && d.final) return tr("The day's TDH is final on the chain.");
  if (d.applied) return tr("Usually final in about 10 minutes.");
  // the accounts the node lists: at most WITHHOLDING_MOST, heaviest first
  const held = d.withholding || [];
  const count = held.length >= 50 ? "At least 50 identities haven't" : held.length === 1 ? "One identity hasn't" : `${held.length} identities haven't`;
  const missing = held.length ? `${count} signed yet.` : "";
  if (t) {
    const when = late ? tr("Later than usual. ") : "";
    if (t.passed) return tr("The next block applies it.");
    return missing ? `${when}${missing}` : late ? tr("Later than usual. Signatures are still coming in.") : tr("Signatures are coming in.");
  }
  if (at === "signed") return `${who}'s signature counts once it's in a block.`;
  if (own === "computed") return tr`${who} signs its result next.`;
  return tr("Nothing is on the chain for this day yet.");
}

// The share bar under Applied while it isn't yet, on Chain: the share
// signed so far of the whole, in one colour on a visible track, with a
// mark at 2/3. Drawn in a 100 x 10 box, stretched to the step's width.
function shareBar(m) {
  const w = Math.min(100, m.whole);
  return s("svg", { class: "ds-share", viewBox: "0 0 100 10", preserveAspectRatio: "none", "aria-hidden": "true" },
    s("rect", { class: "ds-track", y: 2, width: 100, height: 6, rx: 3 }), w > 0 ? s("rect", { class: "ds-bar", y: 2, width: w.toFixed(2), height: 6, rx: 3 }) : null,
    s("rect", { class: "ds-tick", x: "66.2", y: 0, width: "1.4", height: 10 }));
}

// What the line's How? holds: the steps in one breath (docs/ui-words.md,
// 35 words at most). Only describe the ring here when it shows this day's
// tally from the chain.
export const STEPS_HOW_TODAY = "The ring shows the chain's count. A block applies the day once signatures carrying more than 2/3 of the TDH voting on the chain agree. Later signatures leave the ring unchanged.";
export const STEPS_HOW = "Validators sign the day's TDH result on the chain. Once signatures carrying more than 2/3 of the TDH voting on the chain agree on one result, a block applies the day, then becomes final.";

// A validator still catching up can show yesterday's ring above today's steps.
export function todaySteps(ring, day) {
  const same = ring.day === day;
  return { date: !same, how: same && ring.chain ? STEPS_HOW_TODAY : STEPS_HOW };
}

// Seconds into a day past which a day not applied yet is later than usual.
const LATE_AFTER = 2 * 3600 + 15 * 60;

const STATE_WORDS = { done: "done", now: "under way", wait: "to come", warn: "not the chain's result" };

// The line: the five steps in two groups, this validator's two and the
// chain's three, each under its own label, a row on a wide screen and a
// column on a phone (app.css .dsteps), with one sentence under it.
// o.who: this validator's name in the sentence; o.mine: its group's label
// (Today: machine(S).This, as its holder's line says it; default "Your
// validator", as Chain says it beside its blocks and votes); o.how: the How?'s words;
// o.title: the line's heading, with the day's date unless o.date is false
// (Today's ring names the day already); o.bar: the Agreed step's bar while
// it isn't agreed (Chain; on Today the ring shows the day's progress);
// o.unseen: this computer isn't connected, so one line in place of steps.
export function dayLine(S, day, o = {}) {
  const d = chainDayOf(S, day);
  if (!d) return null;
  // Not connected (o.unseen): what this computer holds of the chain says
  // nothing of today, so no steps and no "nothing on the chain"
  // (1 Dec: "misleading - i think this is just bc I have not connected").
  if (o.unseen) return h("div.dayline.unseen", o.title ? h("div.dl-head", h("b", o.title), o.date === false ? null : h("span", dayDate(day))) : null,
    h("p.dl-say", tr`${o.who || tr("This computer")} can't see the 6529 chain until it connects.`));
  const m = dayModel(d, { share: !!o.bar });
  const who = o.who || "This computer";
  // Past the hour a day usually applies by: the node's own alert
  // (TDH_DAY_LATE) says so two hours after the day's last Ethereum block
  // is final, about 02:15 UTC.
  const now = S.now ? S.now() : Date.now() / 1000;
  const late = !d.applied && now >= day * DAY + LATE_AFTER;
  const bar = (i, st) => i === 2 && o.bar && d.tally && !d.tally.passed && st.state === "now";
  // The line joining a step to the one before is lit where that one is done.
  const step = (st, i) => h("li", { class: `ds ${st.state}${i > 0 && m.steps[i - 1].state === "done" && st.state !== "wait" ? " lit" : ""}`, "aria-label": `${st.name}, ${STATE_WORDS[st.state]}${st.say ? `: ${st.say}` : ""}` },
    h("i.ds-dot", { "aria-hidden": "true" }),
    h("span.ds-name", { "aria-hidden": "true" }, st.name),
    // its word, then the bar of the share so far (Chain)
    h("span.ds-sub", { "aria-hidden": "true" }, st.sub || String.fromCharCode(160)), bar(i, st) ? shareBar(m) : null);
  // Rows of data, each step its name and its state, under its group's
  // label (docs/ui-words.md: counted apart from the page's words).
  const steps = h("div.dsteps", { role: "group", "aria-label": tr`The TDH of ${dayDate(day)} on the 6529 chain`, "data-words": "data" },
    h("div.dsg.mine", h("p.dsg-l", o.mine || tr("Your validator")), ownNeeded(d) ? h("ol", m.steps.slice(0, 2).map((st, i) => step(st, i)))
      : h("p.ds-none", tr("Not needed. The chain already has the result."))),
    h("div.dsg.chain", h("p.dsg-l", tr("The chain")), h("ol", m.steps.slice(2).map((st, i) => step(st, i + 2)))));
  return h("div.dayline", { "data-step": m.steps.map((x) => x.state).join(" ") },
    o.title ? h("div.dl-head", h("b", o.title), o.date === false ? null : h("span", dayDate(day))) : null,
    steps,
    // a no-break space: the How? never starts a line alone
    h("p.dl-say", `${daySentence(m, who, late)}\u00a0`, howBox(o.how || STEPS_HOW, null, null)));
}
