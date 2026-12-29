import { tr } from "./language.js";
// The identity page's Validators: each validator of the identity, the days
// it signed, which one counts for the identity on the 6529 chain, and the
// identity's share of the day's agreement.
//
// This validator's own identity reads as Today's "Your validator" card
// does, from the same functions (views.js accountRecord and accountWords):
// one line for the identity, then one for each of its validators. Another
// identity shows only what anyone may see: its validators' signing on the
// days this node holds, its share, and which validator its wallets chose.
// Nothing here asks 6529.io.
//
// "Seat" is the spec's word for the one place an identity has among the
// 6529 chain's validators. On screen it is "counts on the 6529 chain": the
// one validator that counts with the identity's TDH and earns its awards.

import { h, s, dayDate, plural, keyCode, keyNameOf, howBox } from "./lib.js";
import { record, accountRecord, accountWords, validatorWords, firstSigned, isFinal } from "./views.js";
import { share } from "./shield.js";

export const SECTION = { id: "validators", title: "Validators" };

const DAY = 86400;
// The days of another identity's signing the section reads: the node's
// detail of each of the last 7 days, as Keys reads other computers' days.
export const DAYS_SEEN = 7;
// The share of the whole a key holds in its authorization (of 10,000).
const WHOLE = 10000;

const lc = (x) => String(x == null ? "" : x).toLowerCase();
const failed = (x) => !x || (typeof x === "object" && !Array.isArray(x) && typeof x.error === "string");
const dataOf = (x) => (x && typeof x === "object" && !Array.isArray(x) && "data" in x && "read" in x ? x.data : x);
const shortAddr = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : String(a || ""));
// An item the chain or this node doesn't carry yet: its label, then "Coming".
export const coming = (label) => h("div.idp-coming", h("span", label), h("span.idp-tag", tr("Coming")));

// Today, from the page's clock (ms).
const todayOf = (ctx) => Math.floor((Number(ctx && ctx.now) || Date.now()) / 1000 / DAY);
// The wallet the identity chose for the 6529 chain, or the one its single
// wallet counts with by itself (rule version 12's default); null with none.
export const chosenOf = (id) => (id && id.validatorSeat && id.validatorSeat.account) || null;
export const byDefaultOf = (id) => (!chosenOf(id) && id && id.seatDefault && id.seatDefault.account) || null;

export function reads(ctx) {
  const t = todayOf(ctx);
  const out = [
    { key: "status", url: "/api/v1/status", every: 15000 },
    { key: "network", url: "/api/v1/network", every: 60000 },
    { key: "chain", url: "/api/v1/chain", every: 60000 },
  ];
  for (let d = t - (DAYS_SEEN - 1); d <= t; d++) out.push({ key: `day${d}`, url: `/api/v1/cycles/${d}`, every: d === t ? 60000 : 600000 });
  // this validator's own keys and the 41 days of records Today counts
  if (ctx.mine) out.push({ key: "keys", url: "/api/v1/keys", every: 15000 }, { key: "cycles", url: `/api/v1/cycles?from=${Math.max(0, t - 40)}&to=${t}`, every: 60000 });
  // which validator the chosen wallet runs, by its keys on the chain
  const w = chosenOf(ctx.identity) || byDefaultOf(ctx.identity);
  if (w) out.push({ key: "chosen", url: authUrl(w), every: 60000 });
  // each wallet's authorization on the chain: the validators it runs, for
  // the mark ("Runs a validator") and "No validators"
  for (const x of walletsOf(ctx)) out.push({ key: `auth:${x}`, url: authUrl(x), every: 300000 });
  // the identity's validators as the chain's state holds them: the day the
  // chain named each key, and the wallet that stands for the identity
  out.push({ key: "vals", url: valsUrl(ctx.principalId), every: 300000 });
  out.push({ key: "keyDays", url: `/api/v1/chain/id/identities/${lc(ctx.principalId)}/validators/days`, every: 300000 });
  return out;
}
const authUrl = (w) => `/api/v1/chain/authorization?wallet=${lc(w)}`;
// GET identities/{p}/validators (chain-api api_mode/validators.rs), through
// this node: for its own identity and for anyone's.
export const valsUrl = (p) => `/api/v1/chain/id/identities/${lc(p)}/validators?at=head`;

// This node keeps a bounded record of closed award days. A mark on a
// different result also counts. Never infer a miss from an absent mark here:
// the server knows whether the key was on that day's list.
// A gap, an incomplete partition or a duplicated day cannot establish a miss.
function consistentHistory(held, gaps, keys) {
  if (!Number.isSafeInteger(held.from) || !Number.isSafeInteger(held.to)
    || held.from < 0 || held.to < held.from || held.to > 100000000 || held.to - held.from >= 64) return false;
  const day = (d) => Number.isSafeInteger(d) && held.from <= d && d <= held.to;
  const ascending = (ds) => ds.every((d, i) => day(d) && (!i || d > ds[i - 1]));
  if (!ascending(gaps) || gaps.includes(held.from) || gaps.includes(held.to)) return false;
  const excluded = new Set(gaps);
  const seen = new Set();
  return keys.every((k) => {
    const id = lc(k.keyId);
    if (!/^0x[0-9a-f]{64}$/.test(id) || seen.has(id)) return false;
    seen.add(id);
    const days = [...k.signed, ...k.missed];
    return ascending(k.signed) && ascending(k.missed) && k.listed === days.length && new Set(days).size === days.length
      && days.every((d) => !excluded.has(d));
  });
}

function signingHistory(ctx, answer, showPlaceholder) {
  const record = failed(answer) ? null : dataOf(answer);
  if (!record || lc(record.principalId) !== lc(ctx.principalId) || !Array.isArray(record.keys)) {
    if (showPlaceholder && answer && answer.status === 404) return h("p.idv-cap", tr("This validator does not have per-key signing history."));
    return answer && answer.status === 503 ? h("p.idv-cap", tr("Signing history is unavailable on this computer.")) : null;
  }
  if (!record.keys.length) return null;
  const held = record.held;
  if (!held) return h("p.idv-cap", tr("This computer has no signing history for these days yet."));
  if (!Array.isArray(record.gaps) || record.keys.some((k) => !k || !Array.isArray(k.signed) || !Array.isArray(k.missed))) return null;
  if (!consistentHistory(held, record.gaps, record.keys)) return h("p.idv-cap", tr("Signing history is incomplete on this computer."));
  const dates = (days) => days.map((d) => dayDate(d)).join(", ");
  const header = held.from === held.to ? dayDate(held.from, true) : `${dayDate(held.from, true)} – ${dayDate(held.to, true)}`;
  return h("div.idv-history",
    h("p.idv-label", tr("Signing history by validator")),
    h("p.idv-cap", tr`${header} UTC. This count uses the marks the chain recorded for each key, so it can differ from the local account summary. A signature on any result counts here. An abstention counts as a miss. Each key counts only on days it was listed.`),
    record.gaps.length ? h("p.idv-cap", tr`Unknown days excluded · ${dates(record.gaps)}`) : null,
    record.keys.map((key) => {
      const where = key.wallet ? `Wallet ${shortAddr(key.wallet)}` : "Identity account";
      const status = key.status === "dropped" ? " · Removed" : "";
      const score = key.listed ? `Signed ${key.signed.length} of ${plural(key.listed, "day")}` : "No listed days";
      return h("details.idv-days.how", { "data-key": `days:${key.keyId}` },
        h("summary", h("span.idv-code", key.code), ` · ${score}${status}`),
        h("p.idv-meta", where, h("span.idv-code", tr`Key ID ${key.keyId}`)),
        key.missed.length ? h("p.idv-cap", tr`Missed · ${dates(key.missed)}`) : null,
        key.signed.length ? h("p.idv-cap", tr`Signed · ${dates(key.signed)}`) : null);
    }));
}

// ---------------------------------------------------------------- the day each key was named
// The day the chain named each of the identity's keys still named, by the
// key's code: `namedDay`, KeyAuth's changedDay, kept while the key stays
// named. null until the read answers, and from a node without the route
// (404 not_found), so no "Named on" shows; a key without one has none.
export function namedDays(vals, forIdentity = false) {
  const v = failed(vals) ? null : dataOf(vals);
  if (!v || typeof v !== "object" || !Array.isArray(v.wallets)) return null;
  const out = new Map(), seen = new Set();
  for (const a of [...v.wallets, v.identityAccount]) {
    for (const k of a && Array.isArray(a.keys) ? a.keys : []) {
      const d = k && k.namedDay, code = lc(k && k.code);
      // The short code may name several keys. Only the identity-wide
      // minimum remains meaningful when it cannot identify a single row.
      if (!forIdentity && seen.has(code)) { out.delete(code); continue; }
      seen.add(code);
      if (k && k.status === "named" && Number.isSafeInteger(d) && d > 0 && d <= 100000000 && /^[0-9a-f]{8}$/.test(code)) out.set(code, out.has(code) ? Math.min(out.get(code), d) : d);
    }
  }
  return out;
}
// "Validator on record since": the earliest day the chain named one of the
// identity's keys that is still named (the smallest namedDay). Earlier keys
// may have been replaced. Return null with none, or before the read answers.
export function validatorSince(vals) {
  const m = namedDays(vals, true);
  return m && m.size ? Math.min(...m.values()) : null;
}
// The wallet that stands for the identity on the chain, as the validators
// read names it (`standsFor`); null where it names none.
export function standsForOf(vals) {
  const v = failed(vals) ? null : dataOf(vals);
  const w = v && v.standsFor && v.standsFor.wallet;
  return typeof w === "string" && /^0x[0-9a-f]{40}$/.test(lc(w)) ? lc(w) : null;
}
// Whether the validators read answered (a node with the route).
const valsRead = (vals) => !failed(vals) && !!dataOf(vals) && Array.isArray(dataOf(vals).wallets);
// The most wallets the section reads for, a bound on its reads, never
// said on the page: the highest maxWalletsPerIdentity a rule set can set
// (4 to 16, chain-tx rules.rs), so no identity has more.
const MOST_WALLETS = 16;
const walletsOf = (ctx) => ((ctx && ctx.identity && ctx.identity.wallets) || []).slice(0, MOST_WALLETS).map(lc);

// ---------------------------------------------------------------- the validator mark
// One quiet mark for an identity that runs a validator, the same on the
// identity's picture, on its ring and beside this heading: a filled circle
// in the page's ink, a thin ring in its accent, three linked nodes. Its
// name, on hover and on a tap, is MARK_NAME.
export const MARK_NAME = "Runs a validator";
// The glyph inside the mark, in a 24-unit square.
const NODES = [[12, 6.6], [6.9, 15.6], [17.1, 15.6]];
export function markGlyph(cx, cy, size) {
  const k = size / 24, at = ([x, y]) => [cx - size / 2 + x * k, cy - size / 2 + y * k];
  const [a, b, c] = NODES.map(at);
  const line = (p, q) => s("line", { class: "vmark-link", x1: p[0].toFixed(2), y1: p[1].toFixed(2), x2: q[0].toFixed(2), y2: q[1].toFixed(2), "stroke-width": (1.6 * k).toFixed(2) });
  return [
    s("circle", { class: "vmark-disc", cx: cx.toFixed(2), cy: cy.toFixed(2), r: (size / 2 - 0.9 * k).toFixed(2), "stroke-width": (1.6 * k).toFixed(2) }),
    line(a, b), line(b, c), line(c, a),
    ...[a, b, c].map((p) => s("circle", { class: "vmark-node", cx: p[0].toFixed(2), cy: p[1].toFixed(2), r: (2.3 * k).toFixed(2) })),
  ];
}
// The mark as a page element: a button, so a tap shows its name as a hover
// does; `cls` places it (on the picture, beside a heading, in a row).
// One tip, its own (no title as well): on hover, focus or a tap; Esc
// closes it until the pointer or the focus leaves.
export function validatorMark(cls = "") {
  const tip = h("span.vmark-tip", { role: "tooltip" }, MARK_NAME);
  const set = (b, open) => { if (!b || !b.classList) return; b.classList.toggle("open", open); if (b.setAttribute) b.setAttribute("aria-expanded", open ? "true" : "false"); };
  const unshut = (e) => { const b = e && e.currentTarget; if (b && b.classList) b.classList.remove("shut"); };
  return h(`button.vmark${cls ? `.${cls}` : ""}`, { type: "button", "aria-label": MARK_NAME, "aria-expanded": "false",
    onclick: (e) => { const b = e && e.currentTarget; if (!b || !b.classList) return; b.classList.remove("shut"); set(b, !b.classList.contains("open")); },
    onkeydown: (e) => { const b = e && e.currentTarget; if (e && e.key === "Escape" && b && b.classList) { set(b, false); b.classList.add("shut"); } },
    onblur: (e) => { set(e && e.currentTarget, false); unshut(e); },
    onmouseleave: unshut },
  s("svg", { class: "vmark-svg", viewBox: "0 0 24 24", "aria-hidden": "true", focusable: "false" }, markGlyph(12, 12, 24)), tip);
}

// The validators the identity runs, from this node's own reads (never
// 6529.io): each wallet's authorization on the chain, the keys it names,
// on today's list of validators or in a block; else the day's list itself.
// { count, wallet, byWallet } where `wallet` stands for the identity (its
// chosen or single wallet, else the one the day's list counts it through,
// else the one that names the most keys); { count: 0, none: true } once
// every wallet's read says it names none and no day's list has it; null
// while that isn't known yet.
// The states that run: on today's list, applied and not on it (seated
// elsewhere, excluded or lapsed; the node's view doesn't tell a lapse
// apart), or collected for the first list. Not left, superseded or sent.
export const RUNNING = ["in_roster", "in_block", "collected"];
export function runsOf(ctx, data) {
  data = data || {};
  const ws = walletsOf(ctx);
  const byWallet = new Map();
  let answered = 0;
  for (const w of ws) {
    const a = data[`auth:${w}`];
    if (a === undefined) continue;
    if (failed(a)) { if (a && a.status === 404) answered++; continue; }
    answered++;
    const named = Array.isArray(a.keys) ? a.keys.filter((k) => k && (!k.status || k.status === "named")) : [];
    if (named.length && (!a.state || RUNNING.includes(a.state))) byWallet.set(w, named.length);
  }
  const day = shownDay(daysOf(ctx, data));
  // a wallet whose read failed or hasn't answered may run validators too:
  // no count that could be too low, only the day's list where it names a
  // wallet of the identity, and that wallet's count
  if (answered < ws.length) {
    if (!(day && Number(day.acc.keys) > 0 && ws.includes(lc(day.acc.wallet)))) return null;
    const w = lc(day.acc.wallet), n = Number(day.acc.keys);
    return { count: n, wallet: w, byWallet: new Map([[w, n]]), none: false, partial: true };
  }
  if (!byWallet.size && day && Number(day.acc.keys) > 0 && ws.includes(lc(day.acc.wallet))) byWallet.set(lc(day.acc.wallet), Number(day.acc.keys));
  // none: every wallet's answer says no authorization, from a node that
  // follows the chain (one that doesn't answers 404 to all of it)
  const chain = data.chain !== undefined && !failed(data.chain);
  if (!byWallet.size) return ws.length && answered === ws.length && chain && !day ? { count: 0, none: true, wallet: null, byWallet } : null;
  const seat = lc(chosenOf(ctx.identity) || byDefaultOf(ctx.identity));
  const onList = day ? lc(day.acc.wallet) : "";
  const most = [...byWallet.entries()].sort((a, b) => b[1] - a[1])[0][0];
  const wallet = byWallet.has(seat) ? seat : byWallet.has(onList) ? onList : most;
  const count = [...byWallet.values()].reduce((n, k) => n + k, 0);
  return { count, wallet, byWallet, none: false };
}
// "2 validators", "1 validator"; null when not known.
export const runsWords = (r) => (r && r.count > 0 ? plural(r.count, "validator") : null);

// ---------------------------------------------------------------- the day's agreement
// The identity's row on each day this node holds a detail of: its wallets'
// account on the day's roster (CycleDetail.accounts), with the roster's
// whole weight. Newest first.
export function daysOf(ctx, data) {
  const mine = new Set(((ctx.identity && ctx.identity.wallets) || []).map(lc));
  const out = [];
  for (const [k, v] of Object.entries(data || {})) {
    const m = /^day(\d+)$/.exec(k);
    if (!m || failed(v) || !v.record || !Array.isArray(v.accounts)) continue;
    const day = Number(m[1]);
    // yours also by the node's own mark: this computer's keys are on it
    const acc = v.accounts.find((a) => mine.has(lc(a.wallet))) || (ctx.mine ? v.accounts.find((a) => a.own) : null);
    const w = v.accounts.reduce((s, a) => s + (Number(a.weight) || 0), 0);
    if (!acc || !(w > 0)) continue;
    const c = v.record.certificate || null;
    const lead = c ? lc(c.cycle_root) : null;
    const matched = v.record.day === day && (!c || (c.cycle_day === day && /^0x[0-9a-f]{64}$/i.test(lead)));
    const complete = matched && Array.isArray(acc.signed)
      && acc.signed.every((r) => r && /^0x[0-9a-f]{64}$/i.test(r.root)
        && Number.isSafeInteger(r.keys) && r.keys > 0 && r.keys <= acc.keys);
    const marks = complete ? acc.signed : [];
    const signed = marks.filter((r) => !lead || lc(r.root) === lead);
    const other = marks.length > signed.length;
    const keys = signed.reduce((s, r) => s + (Number(r.keys) || 0), 0);
    // "Didn't sign" only on the day's record of who signed: a final
    // certificate above 2/3 (ring.js accountLines), and only once its
    // signing time is over
    const now = !failed(data.status) ? data.status.now_unix : Math.floor((Number(ctx.now) || Date.now()) / 1000);
    const open = !!(v.record.window && now != null && now < v.record.window.closes);
    const closed = Number.isFinite(now) && Number.isSafeInteger(v.record.window?.closes)
      && v.record.window.closes > 0 && now >= v.record.window.closes;
    const known = closed && complete && !!(c && isFinal(c) && c.level === "STRONG");
    const st = signed.length ? "signed" : other ? "other" : open ? "open" : known ? "missed" : "unknown";
    out.push({ day, acc, w, matchedResult: !!lead, part: (Number(acc.weight) || 0) / w, keys, st });
  }
  return out.sort((a, b) => b.day - a.day);
}

// The day whose share the section shows: the newest, unless it is still
// open with no signature of the identity's yet; then the one before.
const shownDay = (days) => days.find((d) => d.st !== "open") || days[0] || null;

// What the identity did that day, after its name ("your identity", "it").
const STATE_WORDS = { signed: "signed", other: "signed another result", open: "hasn't signed yet", missed: "didn't sign" };

// The share, as a figure with its day and what the identity did.
function shareCard(ctx, d) {
  if (!d) return null;
  const did = d.st in STATE_WORDS ? `${ctx.mine ? "your identity" : "it"} ${STATE_WORDS[d.st]}` : "whether it signed isn't known here yet";
  return h("div.idv-stat",
    h("span.idv-label", tr("Share of the day's agreement")),
    h("span.idv-value", share(d.part)),
    h("span.idv-sub", tr`of all TDH in ${dayDate(d.day)}'s agreement · ${did}`),
    // a day's agreement weighs each wallet's TDH of the day before (the
    // roster's, node-api ring.rs RingAccount.tdh)
    h("span.idv-sub", `${dayDate(d.day)}'s agreement uses the TDH counted on ${dayDate(d.day - 1)}.`));
}

// ---------------------------------------------------------------- the one that counts on the chain
// Rule version 12, in force or coming: { now, from } where `from` is its
// first day while it is still to come; null when this node runs no rule
// set with it.
export function seatRule(chain) {
  if (failed(chain)) return null;
  if (Number(chain.rule_version) >= 12) return { now: true, from: null };
  const p = (chain.pending || []).find((x) => Number(x.rule_version) >= 12);
  if (p) return { now: false, from: p.day };
  return chain.seat_default ? { now: false, from: null } : null;
}

// The keys the chosen wallet's authorization names on the chain: every
// validator it lists counts, as its part of the one place.
export function chosenKeys(data) {
  const v = data.chosen;
  if (failed(v) || !Array.isArray(v.keys)) return new Set();
  return new Set(v.keys.filter((k) => !k.status || k.status === "named").map((k) => lc(k.pubkey)));
}
// This identity's validators (yours only: this node knows no other
// identity's keys), this computer first, each with its key.
function ownValidators(S) {
  if (!S) return [];
  const me = ((S.status && S.status.keys) || [])[0];
  const out = me && me.key ? [{ name: "This computer", pubkey: me.key.pubkey }] : [];
  // another validator of the account by its start (the node gives no wallet of its own:
  // every validator of the account signs for the same wallet), never its key
  for (const k of (S.keys && S.keys.account_keys) || []) { const d = k.listed_since_day != null ? k.listed_since_day : k.counts_from_day; out.push({ name: keyNameOf(S, k.pubkey) || (d != null ? `your validator since ${dayDate(d)}` : "your other validator"), pubkey: k.pubkey }); }
  return out;
}
// Which of your validators the chosen wallet runs, in words: "This
// computer", "This computer and your other validator"; null
// where it runs none this node knows of.
function chosenName(ctx, data, S) {
  if (!ctx.mine) return null;
  const pubs = chosenKeys(data);
  const named = ownValidators(S).filter((v) => pubs.has(lc(v.pubkey))).map((v) => v.name);
  if (!named.length) return null;
  const up = (t) => t.charAt(0).toUpperCase() + t.slice(1);
  return named.length === 1 ? up(named[0]) : named.length === 2 ? `${up(named[0])} and ${named[1]}` : `${named.length} of your validators`;
}

// The validator that counts on the 6529 chain, said for this rule and
// this identity. { value, sub, choose } where `choose` marks the identity's
// own choice still to make (the holder's alone).
export function seatWords(ctx, data, S) {
  const rule = seatRule(data.chain);
  if (!rule) return null;
  const id = ctx.identity || {};
  const you = !!ctx.mine;
  const chosen = chosenOf(id), single = byDefaultOf(id);
  // before the rule: the chain picks; from its day an identity with signing
  // rules chooses (one without them keeps the chain's pick)
  if (!rule.now) {
    // the day from the node's schedule (GET /api/v1/chain pending): ahead,
    // "From" that day; once it has come, "Since" it
    const today = Math.floor((Number(ctx.now) || Date.now()) / 86_400_000);
    const ahead = rule.from != null && rule.from > today;
    const when = rule.from != null ? `${ahead ? "From" : "Since"} ${dayDate(rule.from)}` : tr("Soon");
    const sub = id.hasPolicy ? `${when}, ${you ? "your identity chooses" : "it chooses"} which of its validators counts.`
      : `${when}, an identity with signing rules chooses which of its validators counts.`;
    return { value: "Picked by the chain", sub, choose: false, when: rule.from != null ? when : null };
  }
  const v = data.chosen;
  const running = !failed(v) && ["in_roster", "in_block"].includes(v.state);
  if (chosen || single) {
    const w = chosen || single;
    const name = chosenName(ctx, data, S);
    // chosen and not on the chain (no authorization of the wallet, or one
    // in no block and not on today's list): no validator counts that day
    // (spec: a seat named but not admitted leaves the cluster with no seat)
    const gone = !!v && (v.status === 404 || (!failed(v) && !running));
    const value = name || (gone ? "None now" : `The validator of ${shortAddr(w)}`);
    const how = chosen ? tr`Chosen with wallet ${shortAddr(w)}.` : tr`${you ? "Your" : "Its"} identity has one wallet, so its validator counts by itself.`;
    const off = gone ? ` Its validator isn't on the chain now, so none of ${you ? "yours" : "its validators"} counts until it is.` : "";
    return { value, sub: `${how}${off}`, choose: false, wallet: w, gone };
  }
  if (id.hasPolicy) {
    return you ? { value: "None chosen", sub: tr("Until you choose one, none of your validators counts for your identity on the 6529 chain."), choose: true }
      : { value: "None chosen", sub: tr("Until it chooses one, none of its validators counts on the 6529 chain."), choose: false };
  }
  return { value: "Picked by the chain", sub: you ? tr("Your identity has no signing rules, so the chain picks which validator counts. With signing rules, you choose it.") : tr("It has no signing rules, so the chain picks which of its validators counts."), choose: false };
}

export const SEAT_HOW = "On the 6529 chain one wallet of an identity stands for it, with the validators that wallet runs: they carry the identity's TDH and earn its awards. With signing rules the identity chooses that wallet, so a stolen wallet can't take its place. At most it leaves the place empty until the identity chooses again.";

// The wallet the identity's validators run under: the chosen or single
// wallet, else the one the day's roster seats for it (CycleDetail's
// account: the wallet whose authorization lists its keys); null when the
// node names none.
export function runningWallet(s, day, runs = null, stands = null) {
  if (s && s.value !== "Picked by the chain" && s.wallet) return s.wallet;
  // else the day's list; else the one wallet whose authorization names
  // keys; else the wallet the validators read says stands for it
  return (day && day.acc && day.acc.wallet) || (runs && runs.byWallet && runs.byWallet.size === 1 ? runs.wallet : null) || stands || null;
}
function seatCard(ctx, data, S, day, runs) {
  const s = seatWords(ctx, data, S);
  if (!s) return null;
  // one plain line; the dated change is under Why it's chosen
  // none counts (none chosen, or the chosen one off the chain): those words;
  // else the wallet it counts under, where the node names it
  const none = s.gone || s.value === "None chosen" || s.value === "None now";
  return h("div.idv-seatbox", h("p.idv-seat", none ? s.sub : seatHead(ctx, runningWallet(s, day, runs, standsForOf(data.vals)))));
}
export function seatHead(ctx, wallet = null) {
  const [v, f, w] = ctx.mine ? ["your validators", "your identity", "your wallets"] : ["its validators", "this identity", "its wallets"];
  return `The 6529 chain counts ${v} for ${f} through one of ${w}${wallet ? `, ${shortAddr(wallet)}` : ""}.`;
}
// Which validator counts, as one sentence of what is true today.
export function seatLine(ctx, s) {
  const you = !!ctx.mine;
  const whose = you ? "your identity" : "this identity";
  // rule version 2's roster: the chain seats one wallet of the identity (its
  // greatest authorization), and every validator that wallet runs counts;
  // from rule version 12 an identity with signing rules names that wallet
  if (s.value === "Picked by the chain") return tr`Today the 6529 chain picks which of ${you ? "your" : "its"} wallets stands for ${whose}, and every validator that wallet runs counts.`;
  if (s.gone || s.value === "None chosen" || s.value === "None now") return s.sub;
  const many = / and | of your validators$/.test(s.value);
  return tr`${s.value} ${many ? "count" : "counts"} for ${whose} on the 6529 chain today.`;
}

// ---------------------------------------------------------------- this validator's own identity
// The page state Today's card reads, from this section's own answers.
export function stateOf(ctx, data) {
  const st = data.status;
  if (failed(st)) return null;
  const keys = failed(data.keys) ? { keys: st.keys || [], grants: [], account_keys: [] } : data.keys;
  return {
    session: ctx.session || {}, status: st, network: failed(data.network) ? {} : data.network,
    keys, cycles: Array.isArray(data.cycles) ? data.cycles : [], details: {}, alerts: null,
    now: () => st.now_unix,
  };
}

// One validator's days where the identity has only this computer, in the
// card's own words for a validator's line (views.js validatorWords): since
// its start by date where it started within the record, else its last days.
function aloneLine(S, R) {
  if (!R.total) return null;
  const began = firstSigned(S);
  const since = began != null && R.first != null && began >= R.first ? R.first : null;
  return validatorWords({ name: "This computer", mid: "this computer", signed: R.signed || 0, total: R.total, unknown: 0, since, until: null, one: R.total === 1 && R.first != null ? R.first : null }, null);
}

// Each validator's part of the identity's share: its key's share of the
// authorization in effect (KeysView grants), this computer's from its
// status; null where this node doesn't hold it.
function partOf(S, idPart, who) {
  if (!(idPart > 0)) return null;
  let sh = null;
  if (who === "own") {
    const k = (S.status.keys || [])[0];
    sh = k && k.share != null ? Number(k.share) : null;
  } else if (who) {
    const id = lc(who.key_id);
    const g = ((S.keys && S.keys.grants) || []).find((x) => x && x.state === "EFFECTIVE" && (x.keys || []).some((e) => Array.isArray(e) && lc(e[0]) === id));
    const e = g ? g.keys.find((x) => lc(x[0]) === id) : null;
    sh = e ? Number(e[1]) : null;
  }
  return sh != null && sh >= 0 && sh <= WHOLE ? idPart * (sh / WHOLE) : null;
}

function mineBody(ctx, data, day) {
  const S = stateOf(ctx, data);
  if (!S) return [h("p.cap.idp-failed", { role: "status" }, tr("This validator's signing records didn't load. They show here when it answers."))];
  const R = record(S);
  const A = accountRecord(S, R);
  const seat = seatWords(ctx, data, S);
  // the validators the identity's chosen wallet runs, by key
  const pubs = seat && seat.wallet ? chosenKeys(data) : new Set();
  const own = ((S.status && S.status.keys) || [])[0];
  // the day the chain named each of its keys, by its code
  const names = namedDays(data.vals);
  const namedOf = (pub) => (names && pub ? names.get(keyCode(pub)) || null : null);
  const rows = [];
  let head, since;
  if (A) {
    const words = accountWords(A);
    head = words.head;
    since = A.first != null ? `Since ${dayDate(A.first, true)}` : null;
    const others = ((S.keys && S.keys.account_keys) || []);
    A.each.forEach((v, i) => {
      const key = i === 0 ? "own" : others.find((k) => v.name.includes(keyCode(k.pubkey)) || keyNameOf(S, k.pubkey) === v.name) || null;
      const pub = i === 0 ? own && own.key && own.key.pubkey : key && key.pubkey;
      rows.push({ name: noKeyHex(v.name), line: noKeyHex(words.lines[i]), part: day ? partOf(S, day.part, key) : null, counts: !!pub && pubs.has(lc(pub)), named: namedOf(pub) });
    });
  } else {
    const line = aloneLine(S, R);
    head = R.total ? tr`Your identity signed ${R.signed || "none"} of ${plural(R.total, "day")}` : tr("Not signing yet");
    since = R.total > 1 && R.first != null ? `Since ${dayDate(R.first, true)}` : null;
    if (line) rows.push({ name: "This computer", line, part: null, counts: !!(own && own.key) && pubs.has(lc(own.key.pubkey)), named: namedOf(own && own.key && own.key.pubkey) });
  }
  return [
    h("div.idv-head", h("p.idv-big", signedMeans(head)), since ? h("p.idv-cap", since) : null),
    rows.length ? h("ul.idv-list", rows.map((r) => h("li.idv-row",
      h("p.idv-line", onceDated(r.line, r.named)),
      r.named != null || r.counts ? h("p.idv-meta", r.named != null ? h("span", tr`Named on ${dayDate(r.named, true)}`) : null, r.counts ? h("span.idv-tag", tr("Counts for your identity")) : null) : null))) : null,
  ];
}
// A row's line and its "Named on" say the same day once: "since it
// started on Thu 12 Nov" becomes "since it started" when it was named that day.
export function onceDated(line, named) {
  if (named == null || typeof line !== "string") return line;
  return line.replace(`since it started on ${dayDate(named)}`, "since it started");
}

// ---------------------------------------------------------------- another identity
// Its validators' signing on the days this node holds: the identity as a
// whole, since the node lists another identity's keys only as a count.
export function othersRecord(days) {
  const counted = days.filter((d) => d.st !== "open");
  const signed = counted.filter((d) => d.st === "signed" || d.st === "other").length;
  const unknown = counted.filter((d) => d.st === "unknown").length;
  // the closed days it missed, oldest first, from the cycle reads
  const missed = counted.filter((d) => d.st === "missed").map((d) => d.day).sort((a, b) => a - b);
  return { total: counted.length, signed, unknown, missed };
}
// Which days it missed, after the count: "; it missed Wed 2 Dec", two by
// date, more as a number. Empty with none.
export function missedWords(missed) {
  const m = missed || [];
  if (!m.length) return "";
  if (m.length === 1) return `; it missed ${dayDate(m[0])}`;
  if (m.length === 2) return `; it missed ${dayDate(m[0])} and ${dayDate(m[1])}`;
  return `; it missed ${m.length} days`;
}

// How many of its validators signed the day shown, of those on that day's
// list: "Both its validators signed Fri 4 Dec."
export function keysWords(day, n) {
  const on = dayDate(day.day);
  if (day.st === "signed") {
    if (day.keys < n) return tr`${day.keys} of its ${n} validators signed ${on}.`;
    return n === 1 ? tr`Its validator signed ${on}.` : n === 2 ? tr`Both its validators signed ${on}.` : tr`All ${n} of its validators signed ${on}.`;
  }
  if (day.st === "other") return tr`${n === 1 ? "Its validator" : "Its validators"} signed another result on ${on}.`;
  if (day.st === "missed") return tr`It didn't sign ${on}.`;
  if (day.st === "open") return tr`${n === 1 ? "Its validator hasn't" : `Its ${n} validators haven't`} signed ${on} yet.`;
  return tr`Whether ${n === 1 ? "its validator" : "its validators"} signed ${on} isn't known here yet.`;
}

// An identity none of whose wallets names a validator on the chain.
export const NONE_YET = "No validators";
export const NONE_YET_WHY = "None of its wallets runs a validator on the 6529 chain.";
function otherBody(ctx, days, day, runs, data) {
  if (runs && runs.none) return [h("div.idv-head", h("p.idv-big", NONE_YET), h("p.idv-cap", NONE_YET_WHY))];
  const R = othersRecord(days);
  const n = day ? Number(day.acc.keys) || 0 : 0;
  const another = days.some((d) => d.st === "other" || (d.st === "signed" && !d.matchedResult));
  const head = !days.length ? tr`This validator saw none of its validators in the last ${DAYS_SEEN} days`
    : !R.total ? tr("Its days show here once today's signing is over")
      : R.unknown === R.total ? tr`Signing is unknown here for ${plural(R.total, "day")}`
      : R.unknown && !R.signed ? tr`Signing is unknown here for ${plural(R.unknown, "day")}${missedWords(R.missed)}`
      : R.signed === R.total ? tr`Its validators signed all of the last ${plural(R.total, "day")}`
        : tr`Its validators signed ${R.signed || "none"} of the last ${plural(R.total, "day")}${R.unknown ? `, ${R.unknown} not known here` : ""}${missedWords(R.missed)}`;
  const keys = day && n ? keysWords(day, n) : null;
  const list = otherKeys(data, runs);
  return [
    h("div.idv-head", h("p.idv-big", another ? head : signedMeans(head)), keys ? h("p.idv-cap", keys) : null),
    // each wallet named once, then its validators, as 6529.io lists them
    ...[...new Set(list.map((k) => k.wallet))].map((w) => h("div.idv-onwallet",
      h("p.idv-meta", tr`On its wallet ${shortAddr(w)}`),
      h("ul.idv-list.idv-keys", list.filter((k) => k.wallet === w).map((k) => h("li.idv-row",
        h("p.idv-line", h("span", tr("Validator "), h("span.idv-code", k.code)), k.share ? h("span.idv-share", tr`Share ${k.share}`) : null),
        k.named != null ? h("p.idv-meta", h("span", tr`Named on ${dayDate(k.named, true)}`)) : null))))),
  ];
}
// Another identity's validators one by one, as the chain's authorization
// of each wallet names them: the key's code and its share, on the wallet
// that runs it, and the day the chain named it where the validators read
// gives it. Only once every wallet's read answered (runsOf known);
// never a row the node doesn't name.
export function otherKeys(data, runs) {
  if (!runs || runs.none || runs.partial || !runs.byWallet || !data) return [];
  const out = [];
  const names = namedDays(data.vals);
  for (const w of runs.byWallet.keys()) {
    const a = data[`auth:${w}`];
    if (failed(a) || !Array.isArray(a.keys) || (a.state && !RUNNING.includes(a.state))) continue;
    for (const k of a.keys) {
      if (!k || (k.status && k.status !== "named") || !/^[0-9a-f]{8}$/.test(lc(k.code))) continue;
      const sh = Number(k.share);
      out.push({ code: lc(k.code), share: Number.isFinite(sh) && sh >= 0 && sh <= WHOLE ? `${+(sh / WHOLE * 100).toFixed(2)}%` : null, wallet: w, named: names ? names.get(lc(k.code)) || null : null });
    }
  }
  return out;
}

// No key hex on the page: the account-wide card's "(key c7d2e9a4)" after a
// validator's name goes (views.js names a validator by its key's code).
export const noKeyHex = (t) => String(t == null ? "" : t).replace(/ \(key [0-9a-f]{4,}\)/gi, "");
// What "signed" means, the first time the section says it: the head's
// "signed 34 of 35 days" becomes "signed the day's agreement on 34 of 35 days".
export const signedMeans = (t) => String(t).replace(/^(.*?) signed (?!the day's agreement)/, "$1 signed the day's agreement on ");

// ---------------------------------------------------------------- the section
export function render(ctx, data) {
  data = data || {};
  const days = daysOf(ctx, data);
  const day = shownDay(days);
  const S = ctx.mine ? stateOf(ctx, data) : null;
  const seat = seatWords(ctx, data, S);
  const runs = runsOf(ctx, data);
  const history = signingHistory(ctx, data.keyDays, !ctx.mine && (days.length || seat) && !(runs && runs.none));
  // another identity with no validators: one plain line (every identity's
  // page has this part)
  if (!ctx.mine && runs && runs.none) return h("div.card.idp-card.idv.idv-none", otherBody(ctx, days, day, runs, data), history);
  // another identity this node holds no signing of, and no chain rule to
  // say: nothing to show
  if (!ctx.mine && !days.length && !seat) return history ? h("div.card.idp-card.idv", history) : null;
  const body = ctx.mine ? mineBody(ctx, data, day) : otherBody(ctx, days, day, runs, data);
  return h("div.card.idp-card.idv",
    body,
    history,
    h("div.idv-stats", shareCard(ctx, day), seatCard(ctx, data, S, day, runs)),
    // the choice of that wallet is Wallets and money's coming row; another
    // identity's wallet that runs its validators, where the node names none
    // (closed once the validators read answers: it names the wallet, or none)
    !ctx.mine && seat && !runningWallet(seat, day, runs, standsForOf(data.vals)) && !valsRead(data.vals) ? coming(tr("Which of its wallets runs its validators")) : null,
    seat ? howBox(seat.when ? tr`${SEAT_HOW} ${seat.when}, an identity with signing rules chooses that wallet.` : SEAT_HOW, null, null, tr("Why it's chosen")) : null);
}
