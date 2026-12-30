import { language, tr } from "./language.js";
// Network (UI-SPEC §5.8), Keys and its flows (§5.9), History (§5.10),
// Settings (§5.11), Update (§5.12), Leave (§5.13) and Help (§5.14).

import { h, icon, rich, fmt, plural, pct, short, keyCode, keyNameOf, saveKeyName, dayDate, dayRel, relDay, here, monthName, DAY, btn, cmdline, copyBtn, toggle, switchEl, store, control, copyText, whenHere, hereFrom, localDay, shellWord, clear, ago, howBox, helpLink, signingHours, BRIDGES_AT, BRIDGES_SHOWN, isoDate, localTimeOf, postJson, appTalks, tellApp, hhmm } from "./lib.js";
import { rosetteSvg, keycode } from "./picture.js";
import { quilt, bar } from "./shield.js";
import { SIGNER_STATE_WORDS, NO_TDH_WORDS, noteOpen, noteText, isDeparted, GRANT_CHANGED_WHO, grantSegments, grantChangedWords, grantIdentityWords, blockAge, certCommands, machine, howKeys, daysLine, DAYS_CAPTION, derive, isFinal, mainCert, certWeight, ringCounts, ownKey, dayTag, record, recordWords, deadline, levelWord, netFacts, latestGrant, listsKey, countsFrom, recordCtx, countable, keyDays, isTest, missWhy, finalNow, seatCounts, networkFirstDay, keysSoFar, notHeldWhy, firstSigned, signedDayOne, unheldOf, heardWords, certsWords, hasWeights, updateBy, signsNoMore, pastHorizon, PAST_HORIZON, horizonStep, NO_DAILY, URGENT_PAST, isHorizonAlert, horizonAlert, normPath, firstSignDay, ethState, today, roleOf, updateView, updateAvailable, sentence, downloadPage, runningVersion, updateDue, dueDay, countsFromWords, pastDaysHow, REPORT_WHERE, onceListed, certsStay, agoWords, leanCaption, agreedHow, FEW_DECIDE, WEEK_WORDS, updateStep, catchingUp, firstSignLine, firstSignShort, firstSignWhy, recordOf, torWay, torNow, torBlockedLede, torOptions, directAsk, bridgeName, excludedFrom, ownRoot, keyAgainst, makeTorReport, torReportBody, authNote, proxyAddress, setProxy, torBlockedHere, torStuckWords, elapsedWords, onionsOnly, torRestarts, onionWords } from "./views.js";
import { imageRestart, imageWarning, keyOf } from "./views.js";
import { accountsCard, addLink, pick, accountOf } from "./family.js";
import { otherKeyStoppedText, otherKeyStoppedLine } from "./views.js";
import { grantCommands, deviceLinks, splitEditor, splitInit, apportion, pctText, pctsOf, SHARE_TOTAL, localPubkey } from "./grant.js";
import { publicLabel, ipCredit, modeChoice, memory } from "./setup.js";
import { CONTINENT_NAME, countryOf, findCountries } from "./countries.js";
import { peersCard } from "./peers.js";
import { bootstrapLines, midId } from "./peers.js";
import { bridgeCheck, timeMs } from "./lib.js";
import { rulesV7, ruleKnown, VALIDATOR_COVER_IN_GUIDE } from "./chain.js";

export { bootstrapLines };

const page = (eyebrow, title, lede, ...rest) => h("div.pagehead", h("div", { "data-answer": "" }, h("div.eyebrow1", eyebrow), h("h1.display.mt12", title), lede ? h("p.lede", lede) : null), ...rest);
const mainOf = (...kids) => h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids));

// ---------------------------------------------------------------- Network
// The Network page lives in network.js (B46: built around the day's
// agreement meter).
export { network } from "./network.js";
import { readyBrief } from "./network.js";
import { chainKeysCard } from "./chainauth.js";
import { releasesBetween, releasesParts, whatsNewNotes, whenOf } from "./notes.js";
import { urgentUpdate, deadlineNeeds, signsWrong, dueWhen, needsYou, alertNeeds, clockFix, resumeButton, readiness, liveSteps, restartNotice, torCarries, torStuck, torIsTheWay, hideUpload, slotSeconds, hideApplies, hideDoesNothing, blocksShown, hideShownWords, historyHeld, autoInstalls, autoNextStep, autoRestart, autoStalled, autoHandles, autoSays, updateComesFirst, autoRefused, autoBusyElse, autoWentBack, wentBackWords, backRestart, autoBlocked, appUpdaterFailed, macStalled, stalledStep, offRestart, restartFor, restartStep, restartedLine, CHECK_TAKES, STALLED_STEP, VOTE_WAIT, RESTART_WAIT, NO_UPDATER, UPDATER_FRESH } from "./views.js";
export { deadlineNeeds, needsYou } from "./views.js";

// ---------------------------------------------------------------- Keys
// A key that counts today (KeyView.standing).
const COUNTED_NOW = ["AUTHORIZED"];
function accountCard(S, foot = null) {
  const st = S.status;
  const O = machine(S);
  const a = st.account;
  const g = latestGrant(S);
  const nkeys = g ? g.keys.length : 0;
  // The authorization's own day (#3's, though a key it lists may have
  // signed since #2's, B90).
  const from = (g && g.effective_from_day) ?? countsFrom(S) ?? null;
  // The card leads with the authorization, not with wealth; TDH is a row
  // (SCORECARD C4).
  // The account by its address, the authorization a row under it
  // ("Authorization #1" as a headline read as paperwork).
  return h("div.card", h("span.label", S.family ? S.family.name : tr("Your identity")),
    h("div.num.num-m", g ? short(g.account) : a && a.address ? short(a.address) : tr("Not authorized yet")),
    g ? null : h("p.cap.mt4", tr`Your wallet authorizes ${O.this}'s key in setup.`),
    h("hr.rule"),
    // The account's facts, rows of data (docs/ui-words.md: counted apart).
    h("dl.kv", { "data-words": "data" },
      // The day the authorization counts from, said as such ("Since Sun 1 Nov" beside "Signing since Mon 2 Nov").
      // "Valid from" in the authorization's own detail, the one place its
      // first day is said ("counts from Sun 1 Nov" beside
      // "first signs Mon 2 Nov or later" read as two dates for one thing).
      g ? [h("dt", tr("Authorization")), h("dd", `#${g.auth_version}${from != null ? `, valid from ${dayDate(from)}` : ""}`)] : null,
      // "Keys it lists" was an odd word.
      h("dt", tr("Keys authorized")), h("dd", String(nkeys)),
      // The value on its line, its detail beneath, a second dd across the
      // card's width so it keeps one line (B70: "3 wallets · 0.3% of
      // the network's weight" wrapped mid-phrase).
      // The account's part under its TDH, never under the wallets, of the base: the TDH that voted the day
      // before ("of the TDH that votes").
      // One phrase for the account's part on every page (
      // "of the day's TDH" on Today, "of the TDH that voted the day before"
      // here, for one number).
      // The day named as the TDH's (a bare "Fri
      // 13 Nov" read as a mistake), and the account's part of today's TDH
      // left to Today, where today is ("it sits under
      // Fri 13 Nov and says today").
      a && a.tdh != null ? [h("dt", "TDH"), h("dd", fmt(a.tdh)), a.tdh_day != null ? h("dd.cap.ddsub", tr`as of ${dayDate(a.tdh_day)}`) : null] : [h("dt", "TDH"), h("dd", tr`once ${O.this} has computed it`)],
      // A count beside its own label, said once ("Wallets · 3 wallets").
      a && a.tdh != null ? [h("dt", tr("Wallets")), h("dd", String(a.wallets.length))] : null),
    foot);
}

// ---------------------------------------------------------------- after a wallet leaves (rc.26)
// A key of this computer no authorization of its accounts lists now
// (KeyView.unlisted: replaced by a newer one, or listed only by wallets
// that left, departed_only) can't count for the account again: Keys
// retires it once it no longer counts. Never while a list counts it, for
// any account: today's, or before that is resolved the newest resolved
// day's (KeyView.counted_lately, rc.26: a key that counts is never one to
// retire). From a node that doesn't say, never while it counts for the
// account.
export const retirable = (S, k) => !!(k && (k.unlisted || k.departed_only) && k.standing !== "AUTHORIZED_LATER" && k.standing !== "AUTHORIZED"
  && (k.counted_lately != null ? !k.counted_lately : !(k.granted_for && !isDeparted(S, k.granted_for))));
// Its Retire button, then a confirm step (RetireKey: the key stays in the
// key store, never signs again, and no authorization changes).
export function retireBlock(S, A, k) {
  const O = machine(S);
  const code = keyCode(k.key.pubkey);
  const w = (k.departed_wallets || [])[0];
  const why = h("p.small.mt4", k.departed_only ? tr`Only an old authorization from ${w ? short(w) : "a wallet"}, which left your identity, lists it, so it can't sign for your identity again without a new authorization.`
    : tr("Your identity's authorization no longer lists it, so it can't sign for your identity again without a new authorization."));
  if (S.retireAsk !== k.key.key_id) return [why, h("div.btns.mt8", btn(tr("Retire"), { cls: "btn-sm btn-ghost", on: () => { S.retireAsk = k.key.key_id; A.rerender(); } }))];
  return [why, h("div.card.tight.bad-card.mt8", { role: "alertdialog", "aria-label": tr`Retire key ${code}?` },
    h("b", tr`Retire key ${code}?`),
    h("p.small.mt4", tr`${O.This} stops using it for good. Its past signatures stay in the record.`),
    h("div.btns.mt12", btn(`Retire key ${code}`, { cls: "btn-sm btn-danger", on: async () => { S.retireAsk = null; await A.control({ command: "retire_key", key_id: k.key.key_id }, `Key ${code} is retired.`); } }),
      btn(tr("Cancel"), { cls: "btn-sm btn-quiet", on: () => { S.retireAsk = null; A.rerender(); } })))];
}
// What Keys says first about this computer's key: it counts for an account
// this computer doesn't know (KeyView.unknown_account; a warning, it still
// signs), or a wallet that left the account lists it (the key that counts,
// or one only such wallets list). The way on is a new key, signed by a
// wallet in the account; the old one is retired once the new one counts.
export function keysNotice(S) {
  const O = machine(S);
  const me = (S.status.keys || [])[0] || null;
  if (!me || me.excluded_until != null) return null;
  const code = keyCode(me.key.pubkey);
  const replace = h("div.btns.mt12", btn(tr("Replace with a new key"), { href: "/keys/replace", cls: "btn-sm btn-primary", icon: "swap" }));
  const counts = !!me.granted_for || me.standing === "AUTHORIZED" || me.standing === "AUTHORIZED_LATER";
  if (me.unknown_account) {
    return h("div.card.tight.bad-card.mb16", h("b", tr`Key ${code} counts for an identity ${O.this} doesn't know.`),
      h("p.small.mt4", tr`Today it signs for the identity of ${short(me.unknown_account)}, and no wallet that authorized ${O.this} is in it. If it isn't your identity, replace the key with a new one signed by a wallet in your identity.`), replace);
  }
  // rc.26: listed but counting for no account (two accounts' authorizations
  // list it, or it is barred): signing again doesn't help, a new key does.
  if (me.uncountable) {
    return h("div.card.tight.bad-card.mb16", h("b", me.uncountable === "POOLED" ? tr`Key ${code} counts for no identity: two identities' authorizations list it.` : tr`Key ${code} can't count for its identity.`),
      h("p.small.mt4", tr("Signing again doesn't change that. Replace the key with a new one signed by a wallet in your identity.")), replace);
  }
  const w = (me.departed_wallets || [])[0];
  if (!w) return null;
  return h("div.card.tight.bad-card.mb16", h("b", counts ? tr`A wallet that left your identity, ${short(w)}, still lists key ${code} in an old authorization.` : me.departed_only ? tr`Only an old authorization from ${short(w)}, a wallet that left your identity, lists key ${code}.` : tr`A wallet that left your identity, ${short(w)}, lists key ${code} in an old authorization, and the key doesn't count.`),
    h("p.small.mt4", `${counts || !me.departed_only ? "" : tr("It can't count for your identity again. ")}Replace the key with a new one signed by a wallet in your identity, then retire the old one.`), replace);
}

// ---------------------------------------------------------------- Your account's keys (B24)
const sameKeyId = (a, b) => String(a || "").toLowerCase() === String(b || "").toLowerCase();
// Another computer's last seven days where the node says nothing of its
// key (KeysView.account_keys from an older node): not known here, never a
// miss. A key's own daily report is its own word, never the day's final
// certificate, so it says nothing either way (rc.26).
export function otherDays(S, id, from) {
  const t = S.status.today;
  const out = [];
  for (let d = t - 6; d <= t; d++) {
    const today = d === t;
    if (from != null && d < from) { out.push({ day: d, st: "pre", today }); continue; }
    out.push({ day: d, st: today ? "open" : "unknown", today });
  }
  return out;
}

// Another computer's key as the node knows it (KeysView.account_keys, B90):
// its standing, the first day of the unbroken run of authorizations that
// list it, the days it signed and where its newest report says it runs.
export function accountKey(S, id) {
  return ((S.keys && S.keys.account_keys) || []).find((a) => sameKeyId(a.key_id, id)) || null;
}
// The first day of the unbroken run of the account's authorizations that
// list `id`, from the newest back (B90: a key in #2 and #3 has signed since
// #2's day); from an older node, worked out from the grants this page holds.
export function listedSince(S, id) {
  const a = accountKey(S, id);
  if (a && a.listed_since_day != null) return a.listed_since_day;
  const g = latestGrant(S);
  const gs = ((S.keys && S.keys.grants) || []).filter((x) => x && x.state !== "DRAFT" && g && sameKeyId(x.account, g.account)).sort((x, y) => y.auth_version - x.auth_version);
  let since = null;
  for (const x of gs) {
    if (!(x.keys || []).some(([k]) => sameKeyId(k, id))) break;
    if (x.effective_from_day != null) since = x.effective_from_day;
  }
  return since;
}
// A void authorization of this account (VOIDED): the
// wallet signed two different authorizations with one number, so neither
// counts. Said once, with the step.
export function voidedCard(S) {
  // rc.26: only the account's own wallets' (latestGrant's filter): never a
  // wallet's that left it, nor the other part of a split's, an account of
  // its own.
  const a = S.status && S.status.account;
  const ws = a && a.wallets_known && a.wallets && a.wallets.length ? a.wallets : null;
  const member = (x) => (ws ? ws.some((w) => sameKeyId(w, x.account)) : !isDeparted(S, x.account));
  const g = ((S.keys && S.keys.grants) || []).filter((x) => x && x.state === "VOIDED" && member(x)).sort((x, y) => y.auth_version - x.auth_version)[0];
  if (!g) return null;
  // A newer authorization already replaced it: nothing to sign (slice 2
  // review: #2 void beside #3 in force still said "Sign a new one"). The
  // account's authorization ranks by block, then number (rc.26: one
  // wallet's number says nothing of another's).
  const now = latestGrant(S);
  const rank = (x) => [Number(x.ref_block_number) || 0, Number(x.auth_version) || 0];
  if (now && (sameKeyId(now.account, g.account) ? now.auth_version > g.auth_version : rank(now)[0] > rank(g)[0] || (rank(now)[0] === rank(g)[0] && rank(now)[1] > rank(g)[1]))) return null;
  return h("div.card.tight.bad-card.mt20", h("b", `Authorization #${g.auth_version} is void.`),
    h("p.small.mt4", tr("Your wallet signed two different authorizations with this number, so neither counts. Sign a new one.")),
    h("div.btns.mt12", btn(tr("Sign again"), { href: "/setup/authorize", cls: "btn-sm btn-primary" })));
}
// Its last seven days from what the node knows: a day before it counted
// is a quiet slot, a day whose signers aren't known here another, never a
// miss (B90: "No signing days yet" for keys that had signed). Known are
// the days from days_from to days_to (rc.26: a computer off until
// yesterday doesn't know those days yet, and they aren't misses).
export const knownDay = (a, d) => a.days_from != null && d >= a.days_from && (a.days_to == null || d <= a.days_to);
export function accountKeyDays(S, a, from) {
  const t = S.status.today;
  const out = [];
  const signed = new Set(a.signed_days || []);
  const rootOf = (d) => { const c = mainCert(recordOf(S, d)) || netFacts(S).days.find((x) => x.cycle_day === d); return c ? c.cycle_root : null; };
  for (let d = t - 6; d <= t; d++) {
    const today = d === t;
    if (from != null && d < from) { out.push({ day: d, st: "pre", today }); continue; }
    if (signed.has(d)) { out.push({ day: d, st: "signed", root: rootOf(d), today }); continue; }
    // today's signatures aren't checked here while this machine catches up
    if (today ? a.days_from == null || catchingUp(S) : !knownDay(a, d)) { out.push({ day: d, st: "unknown", today }); continue; }
    out.push({ day: d, st: today ? "open" : "miss", today });
  }
  return out;
}
// Where its report says it runs, in the Network page's words (network.js
// placeOf): "Data center · Germany", "Home · Europe"; null without a report.
const KIND_NAME = { home: "Home", office: "Office", rack: "Data center", offgrid: "Off grid", sea: "At sea" };
const continentKeyOf = (x) => { const k = String(x || "").replace(/([a-z])([A-Z])/g, "$1_$2").toUpperCase(); return CONTINENT_NAME[k] ? k : null; };
export function keyPlace(p) {
  if (!p) return null;
  const kind = KIND_NAME[String(p.infrastructure || "").toLowerCase().replace(/[^a-z]/g, "")] || null;
  const c = p.country ? countryOf(p.country) : null;
  const k = continentKeyOf(p.continent);
  const where = c ? c.name : k ? CONTINENT_NAME[k] : null;
  return [kind, where].filter(Boolean).join(" · ") || null;
}
// Another computer of the account where the Network page says it runs
// (network.js whereOf, rc.26): the data center this computer reaches it
// at directly ("Frankfurt (europe-west3) · data center · Google",
// AccountKeyView.link_place), else its newest report's place; null
// without either.
export const accountKeyPlace = (a) => a?.place?.country === "XS" ? keyPlace(a.place) : (a && (a.link_place || keyPlace(a.place))) || null;
// A key's first signed day, said as the node is sure of it
// (KeyView.first_signed_sure, the Network page's rule: rc.26, audit row 3,
// a node installed on Friday said "Signing since Fri" of a key signing for
// weeks): its first signature, or one on or before that day. A node that
// doesn't say: the day as it is.
export const signingSince = (k, day) => (k && k.first_signed_sure === false ? `First signed on or before ${dayDate(day)}` : `Signing since ${dayDate(day)}`);

// Every key of the account's authorization, with its computer, its role,
// its share and its days; the split, and adding a computer, in place.
function accountKeys(S, A, x) {
  const st = S.status;
  const O = machine(S);
  const me = st.keys[0] || null;
  const g = latestGrant(S);
  const E = S.keyEdit;
  // 0.31.7: this account can leave this computer (family.js lens), unless
  // the page shows it because All accounts is chosen.
  const removable = !!(S.family && !S.family.all);
  if (E) {
    return h("div.card", h("span.label", S.family ? tr("This identity's keys") : tr("Your identity's keys")),
      h("p.small.mb16", tr("Choose each computer's share of your identity. Each key signs only for its own share, and a computer that is off leaves its share uncounted that day.")),
      splitEditor(S, A, E, { label: tr("Review and sign"), cancel: () => { S.keyEdit = null; A.rerender(); },
        onDone: (keys, pubkeys) => { S.grantPlan = { variant: "edit", account: E.account, keys, pubkeys, version: E.version }; A.go("/grant"); } }));
  }
  // Every key this validator holds is this computer's (rc.10: a tester's
  // PC held two, and Keys called the second "Another computer"); another
  // computer's key is one the authorization lists and this one doesn't
  // hold.
  const localOf = (id) => st.keys.find((k) => sameKeyId(k.key.key_id, id)) || null;
  const rows = g ? g.keys.map(([id, share], i) => ({ id, share, at: i, pubkey: (g.pubkeys || [])[i] || localPubkey(S, id), mine: !!(me && sameKeyId(me.key.key_id, id)), local: me && !sameKeyId(me.key.key_id, id) ? localOf(id) : null })) : [];
  if (me && !rows.some((r) => r.mine)) rows.unshift({ id: me.key.key_id, share: null, at: -1, pubkey: me.key.pubkey, mine: true });
  const parts = g && g.keys.length ? apportion(g.keys.map(([, s]) => Number(s)), SHARE_TOTAL) : [];
  const counts = g && g.effective_from_day != null && g.effective_from_day <= st.today;
  // An earlier authorization listed this machine's key: "no longer", else
  // "not yet" (a new computer's key read as dropped).
  const everListed = onceListed(S, me);
  const excluded = !!(me && me.excluded_until != null);
  // Stop one key: an authorization without it, the other keys keeping
  // their proportions (Another computer's Stop, and a second key of this
  // computer's, rc.10).
  const stopKey = (id, pubkey) => {
    const E = splitInit(S, g, []);
    const at = E.rows.findIndex((x2) => sameKeyId(x2.id, id));
    if (at >= 0) E.rows.splice(at, 1);
    const p = pctsOf(E.rows.map((x2) => Number(g.keys.find(([kid]) => sameKeyId(kid, x2.id))[1])));
    E.rows.forEach((x2, i) => { x2.pct = p[i]; });
    E.note = tr`Without ${pubkey ? keyCode(pubkey) : "that key"}, the other keys keep their proportions. Sign this, and from the next day that computer's key doesn't count.`;
    S.keyEdit = E;
    A.rerender();
  };
  // This computer holds more than one key the authorization lists (rc.10,
  // a tester's PC after two presses of Make my key): its rows are alike,
  // Rename only, and one line under the card's head says why both are
  // here and offers to stop the extra one. Replace waits for one key.
  const extra = rows.filter((r) => r.local);
  const several = extra.length > 0 && rows.some((r) => r.mine && r.at >= 0);
  // The key this page takes as this computer's (the node lists its keys by
  // keyId, the first is Today's) first, so Stop key names a lower row and
  // the key kept is Today's (rc.10). Each row keeps its share (r.at).
  if (several) rows.sort((a, b) => (b.mine ? 1 : 0) - (a.mine ? 1 : 0));
  // Each row on one text edge right of its icon: the name with its role,
  // the key, the days, the weight; its actions together, top right
  // (B70).
  let anyDays = false;
  const block = (r) => {
    // A Signer is a computer whose key a wallet authorized; a Watcher has
    // no key, or one not authorized yet (the roles of 2026-11-01).
    const listed = r.at >= 0;
    // The node's rule (StatusSnapshot.role): a Signer once its
    // authorization counts, history or not (Keys said
    // Watcher while This Mac said Signer).
    // Another computer's key stands by the node's word for it, from the
    // earliest authorization that has listed it without a break (B90: three
    // computers signing since #2 showed Watcher, from #3's day). A joiner
    // that can't settle that day yet calls it later (standing.rs), so the
    // day the run started decides.
    // A second key of this computer's stands by its own KeyView.
    const lk = r.local;
    const ak = r.mine || lk ? null : accountKey(S, r.id);
    const since = r.mine ? null : lk ? (lk.counts_from_day != null ? lk.counts_from_day : listedSince(S, r.id)) : listedSince(S, r.id);
    const signer = listed && (r.mine ? x.counts : lk ? lk.standing === "AUTHORIZED" || (lk.standing === "AUTHORIZED_LATER" && since != null && since <= st.today) : ak ? ak.standing === "AUTHORIZED" || (ak.standing === "AUTHORIZED_LATER" && since != null && since <= st.today) : since != null ? since <= st.today : counts);
    // One word beside the name, so it stays there (B70); the row
    // says when the key starts to count.
    // An excluded account's key is neither (a green
    // "Signer" beside "can never sign for it again").
    // A key authorized from a later day says until when (B76's words: "Watcher" beside "Authorized · signs from Sun 15
    // Nov" said two things), and one still waiting for the history says it
    // is getting ready, as This computer does.
    const laterFrom = r.mine ? x.from : since;
    const later = listed && laterFrom != null && laterFrom > st.today;
    const role = r.mine && excluded ? h("span.rolechip.excluded", tr("Excluded")) : r.mine && listed && x.waits ? h("span.rolechip", tr("Getting ready"))
      : signer ? h("span.rolechip.signer", tr("Signer")) : h("span.rolechip", later ? tr`Watcher until ${dayDate(laterFrom)}` : tr("Watcher"));
    const own = keyNameOf(S, r.pubkey);
    // Another computer by the name the holder gave it, else where it runs
    // (rc.6: "tell us where they are as opposed to 'another
    // computer'") in the Network page's words for it (rc.26: the
    // public list said Frankfurt and data center, Keys generic words):
    // the data center this computer reaches it at, else its newest report.
    const place = ak ? accountKeyPlace(ak) : null;
    // No tag that says the name again (a Linux computer's default name is
    // "This computer").
    const name = r.mine || lk ? [own || O.device, own || O.device !== O.This ? h("span.tag", O.This) : null] : [own || place || "Another computer"];
    const placeNote = !r.mine && !own && !place && ak ? h("span.cap.kplace", catchingUp(S) ? tr`Where it runs shows once ${O.this} has its daily report.` : ak.place ? tr("Its daily report doesn't say where it runs.") : tr`No report of it has reached ${O.this} yet.`) : null;
    // The validator keeps the name (rc.20: the app's window forgot it when
    // it closed), so only a signed-in page can change it; one that isn't
    // says so and how to sign in, never a box that keeps nothing.
    const namer = r.pubkey && S.naming === r.pubkey ? (() => {
      // The strip at the top says why and how back.
      if (!(S.session && S.session.admin)) return h("p.small.mt12", { role: "status" }, tr("This page can't rename keys."));
      const inp = h("input.input.namein", { type: "text", id: `name-${keyCode(r.pubkey)}`, value: own || "", placeholder: r.mine || lk ? O.device : tr("Office PC"), maxlength: "40", "aria-label": tr`A name for key ${keyCode(r.pubkey)}` });
      const save = async () => {
        try {
          await saveKeyName(S, r.pubkey, inp.value);
          S.naming = null;
          A.rerender();
        } catch (e) {
          // Signed out since the box opened: the strip says how back.
          if (e && (e.status === 401 || e.status === 403)) { S.naming = null; return A.refresh(); }
          A.flash(tr("The name wasn't kept. Try again."), true);
        }
      };
      inp.addEventListener("keydown", (e) => { if (e.key === "Enter") save(); if (e.key === "Escape") { S.naming = null; A.rerender(); } });
      return h("div.row.namerow.mt12", inp, btn(tr("Save"), { cls: "btn-sm btn-ghost", on: save }));
    })() : null;
    // Another computer's key stops by an authorization without it: the
    // split, that key left out, the others keeping their proportions.
    const stopOther = () => stopKey(r.id, r.pubkey);
    // Three buttons of one height and style, Stop in red (a borderless Rename beside bordered Replace and Stop).
    const rename = r.pubkey ? btn(tr("Rename"), { cls: "btn-sm btn-ghost", on: () => { S.naming = S.naming === r.pubkey ? null : r.pubkey; A.rerender(); } }) : null;
    // An excluded account's key can never sign for it again (P53 §13.1):
    // a new key is the one thing to do.
    // Stop set apart from Rename and Replace (the red Stop
    // beside Rename was feared as a slip of the finger).
    const acts = several && (r.mine || r.local) ? [rename]
      : r.mine && excluded ? [btn(tr("Make a new key"), { href: "/keys/replace", cls: "btn-sm btn-primary", icon: "key" })]
      // This computer's key, left out of an authorization that lists other
      // computers' keys: nothing of its own to stop or replace, and both
      // would sign one that drops theirs (rc.20).
      : r.mine && !listed && g && g.keys.length ? [rename]
      : r.mine
      ? [rename, btn(tr("Replace"), { href: "/keys/replace", cls: "btn-sm btn-ghost", icon: "swap" }), btn(tr("Stop"), { href: "/keys/stop", cls: "btn-sm btn-danger kstop" })]
      : [rename, listed && g.keys.length > 1 ? btn(tr("Stop"), { cls: "btn-sm btn-danger kstop", on: stopOther }) : null];
    // Percent only on Keys (percent and "share 6,000"
    // were two number systems for one thing); the wallet's own numbers
    // are said beside its picture. The word is share ("weight" beside "share" read as two things).
    const share = r.mine && excluded ? tr`Your identity counts again from ${dayDate(me.excluded_until)}, with a new key`
      : listed ? [h("b", pctText(parts[r.at])), S.family ? " share of this identity" : " share of your identity"] : r.mine && everListed ? tr("No longer in your authorization") : tr("Not in your authorization yet");
    const from = r.mine ? (listed ? x.from : null) : since != null ? since : g.effective_from_day;
    if (from != null && from <= st.today) anyDays = true;
    // This machine's key before its first day: when and why that day
    // (B92). Another computer's: its days as the node knows them, and
    // while this machine catches up and knows none, that they show later,
    // never "no signing days" (B90).
    const later2 = from != null && from > st.today;
    const unknownDays = `Signing days show once ${O.this} has the history.`;
    const days = r.mine ? (later2 ? [h("p.cap.daysline", firstSignLine(S, O, { noWhy: true })), firstSignWhy(S)] : daysLine(st.keys.length > 1 ? keyDays(S, st.today - 6, st.today, true, r.id) : x.qd, from, st.today))
      // a second key of this computer's: its own days, from the records
      : lk ? daysLine(later2 ? [] : keyDays(S, st.today - 6, st.today, true, r.id), from, st.today)
      : ak ? (later2 ? daysLine([], from, st.today) : ak.days_from == null && !(ak.signed_days || []).length ? h("p.cap.daysline", unknownDays) : daysLine(accountKeyDays(S, ak, from), from, st.today))
        : catchingUp(S) && !later2 ? h("p.cap.daysline", unknownDays) : daysLine(otherDays(S, r.id, from), from, st.today);
    return h("div.keyitem",
      h("span.face", icon(r.mine || lk ? O.icon : "computer", "")),
      h("div.kid", h("div.kname", h("span", name[0]), name.slice(1), role), placeNote,
        h("div.kfp", r.pubkey ? keycode(r.pubkey) : h("span.cap", tr("key code not known")), r.mine ? h("span.cap", x.standing) : lk && signer && lk.first_signed_day != null ? h("span.cap", signingSince(lk, lk.first_signed_day)) : null), namer,
        // An excluded account's key never counts for it again (P53 §13.1):
        // said on the key itself.
        // Excluded from what, said plainly ("banned?").
        r.mine && me && me.excluded_until != null ? h("p.small.bad.mt8", tr`The network doesn't count your identity's signatures until ${dayDate(me.excluded_until)}. This key can never sign for your identity again, so make a new key.`) : null),
      h("div.kact", acts),
      h("div.kdays", days, ak ? otherKeyStoppedLine(S, r.id) : null),
      // Its share, a figure of the row (counted apart as data, rc.10);
      // a sentence in its place is read.
      h("p.small.kwt", listed && !(r.mine && excluded) ? { "data-words": "data" } : {}, share));
  };
  const items = rows.map(block);
  return h("div.card.keyscard",
    // The authorization's number is the side card's row, said once.
    h("div.spread.wrapgap", h("span.label.m0", S.family ? tr("This identity's keys") : tr("Your identity's keys")), g && g.keys.length > 1 ? h("span.cap", plural(g.keys.length, "key")) : null),
    anyDays ? h("p.cap.mt4", DAYS_CAPTION) : null,
    several ? h("div.twokeys.mt12", h("p.small", tr`${O.This} holds ${extra.length + 1} keys. ${extra.length === 1 ? "Both" : "All"} sign, so nothing is lost, and one is enough.`),
      h("div.btns.mt8", extra.map((r) => btn(`Stop key ${r.pubkey ? keyCode(r.pubkey) : ""}`.trim(), { cls: "btn-sm btn-ghost", on: () => stopKey(r.id, r.pubkey) })))) : null,
    h("div.keylist", items), x.olds,
    h("div.keysfoot"),
    // Lean (docs/ui-words.md): the buttons, then what each does and why
    // anyone runs more than one computer, each behind its How?. What Stop
    // does before anything stops. B48's words for
    // more computers, as shares, never weight, a split or a backup
    // ("should I have two in case one is off?";
    // P53 §15.2a, D147). Another account is in How keys work ("Sign for a different account" under the buttons read as
    // signing for someone else).
    // How keys work is the foot's one link, with the two folds on its line
    // (14 Nov: folds stacked, each alone on a line).
    h("div.btns", g && g.keys.length ? btn(tr("Change shares"), { cls: "btn-sm btn-ghost", on: () => { S.keyEdit = splitInit(S, g, []); A.rerender(); } }) : null,
      btn(tr("Add a computer"), { href: "/keys/add", cls: "btn-sm btn-ghost", icon: "plus" }),
      // 0.31.7: with two or more accounts here, this one can leave this
      // computer without its wallet (family.js removePage), for
      // the account its address names; not while All accounts is chosen,
      // so it never acts on an account nobody picked.
      removable ? btn(tr("Remove from this computer"), { href: `/keys/remove-account/${S.family.address}`, cls: "btn-sm btn-ghost" }) : null),
    // What Remove doesn't do, in the open under its button, never only in a
    // fold: it isn't a revocation.
    removable ? h("p.small.mt8.removeline", tr("Remove from this computer retires its key here and needs no wallet. It doesn't change the identity's authorization on the chain; its wallet does that with Stop.")) : null,
    h("div.howrow.mt8",
    // What Replace costs (it sat beside Rename as if
    // harmless), and what more computers are for, never a backup
    // ("then what are they for?"), in one
    // fold (14 Nov: one fold a card).
    // 0.31.7: what Stop does beside Remove, where both are offered (design
    // question 5: both stay).
    howBox(tr`Replace makes a new key here and needs one wallet signature. So does Stop.${g && g.keys.length ? tr(" Change shares sets each computer's part.") : ""} Up to 16 computers can share ${S.family ? "this identity" : "your identity"}; one that's off leaves its share uncounted.${removable ? tr(" Stop needs this identity's wallet and stops its keys on every computer.") : ""}`, "keys", null, tr("What these buttons do")),
    h("a.small", { href: "/keys/how", "data-nav": "" }, tr("How keys work"))));
}

// Keys › Replace for the same account: the new key in the old key's place,
// with its share, and every other key as the authorization lists it (by
// keyId: the node keeps another computer's key from this wallet's grant).
// Before, the other keys were kept by keep_current, and so was the old key.
export function replacePlan(g, me, fresh, acct) {
  const old = me ? me.key.key_id : null;
  const at = g && old ? g.keys.findIndex(([id]) => id.toLowerCase() === old.toLowerCase()) : -1;
  // One key's share said out of 10,000, as every authorization says shares
  // (setup wrote one key as 1, Keys wrote 5,000).
  const replaces = me && keyCode(me.key.pubkey) !== keyCode(fresh.pubkey) ? keyCode(me.key.pubkey) : undefined;
  // rc.26: the old key isn't in the account's authorization (only a wallet
  // that left lists it): the other computers' keys stay, and the new key
  // joins them with an average share.
  if (g && at < 0 && g.keys.length) {
    const shares = g.keys.map(([, s]) => Number(s));
    const parts = apportion([...shares.map((s) => s * shares.length), shares.reduce((a, b) => a + b, 0)], SHARE_TOTAL);
    const keys = [...g.keys.map(([id], i) => [id, parts[i]]), [fresh.key_id, parts[shares.length]]];
    const pubkeys = [...g.keys.map((_, i) => (g.pubkeys || [])[i]), fresh.pubkey].filter(Boolean);
    return { variant: "replace", account: acct, keys, pubkeys, version: g.auth_version, replaces };
  }
  if (!g || at < 0) return { variant: "replace", account: acct, keys: [[fresh.key_id, SHARE_TOTAL]], pubkeys: [fresh.pubkey], replaces };
  const keys = g.keys.map(([id, s], i) => (i === at ? [fresh.key_id, s] : [id, s]));
  const pubkeys = g.keys.map((_, i) => (i === at ? fresh.pubkey : (g.pubkeys || [])[i])).filter(Boolean);
  return { variant: "replace", account: acct, keys, pubkeys, version: g.auth_version, replaces: keyCode(me.key.pubkey) };
}

export function keys(S, A, sub) {
  const st = S.status;
  const O = machine(S);
  const me = st.keys[0];
  const g = latestGrant(S);
  const acct = g ? g.account : st.account ? st.account.address : null;
  // 0.31.7: the local key this account's authorization serves, for the
  // plans that list this computer's key (views.js keyOf; st.keys[0] with
  // one account).
  const mine = keyOf(S, acct) || me;
  let main, h1, lede = tr("Each computer makes its own key and keeps it. Your wallet chooses which keys sign each day's result for your identity, and one new signature changes that at any time.");
  const plan = (p) => { S.grantPlan = p; A.go("/grant"); };
  if (sub === "replace" || sub === "move") {
    // Another account on its own page, so Replace has one path.
    const other = sub === "move";
    // Named as what it is for ("Sign for a different
    // account" read as signing for someone else).
    // "is my second wallet another account?", and the
    // warning on the page it guards.
    h1 = other ? tr`Use ${O.this} for a different 6529 identity.` : tr`Replace ${O.this}'s key.`;
    // Its own lede, not the Keys page's. Then, in one line,
    // what the old account is left with (three codes in
    // one sentence read as a trap).
    const alone = !!(other && g && g.keys.length === 1 && me && listsKey(g, me));
    lede = other ? tr`${O.This} makes a new key for that identity.${alone && acct ? tr` Then no computer signs for ${short(acct)} until you add one.` : tr(" It stops using its old key.")}`
      : tr("Make a new key here and sign once with your wallet. From tomorrow it signs instead of the old key.");
    const fresh = S.freshKey;
    const make = async () => {
      // 0.31.7: with two or more accounts, made for the account shown, so it
      // stays under it until its wallet signs.
      const r = await A.control({ command: "generate_key", label: O.device, ...(S.family ? { account: S.family.address } : {}) }, null);
      if (r && r.key) { S.freshKey = r.key; A.rerender(); }
    };
    // "stored", never "encrypted" (the key's password
    // sits beside it, so was it locked or not?).
    main = h("div.card.you", h("ol.checks",
      h("li", { class: fresh ? "done" : "now" }, icon(fresh ? "checkc" : "key"), h("div", tr`New key made on ${O.this}`, h("span.sub", fresh ? keycode(fresh.pubkey) : tr`The validator makes it here, on ${O.this}.`)), h("span.r", fresh ? "done" : "first")),
      other
        ? h("li", { class: fresh ? "now" : "wait" }, icon("wallet"), h("div", tr("A wallet of the other identity signs its next authorization"), h("span.sub", fresh ? tr`It adds ${keyCode(fresh.pubkey)} to that identity's keys, with the share you choose. No gas.` : tr("It adds the new key to that identity's keys. No gas."))), h("span.r", fresh ? "next" : ""))
        : h("li", { class: fresh ? "now" : "wait" }, icon("wallet"), h("div", `Your wallet signs authorization #${g ? g.auth_version + 1 : 1}`, h("span.sub", fresh && me ? tr`It lists ${keyCode(fresh.pubkey)} instead of ${keyCode(me.key.pubkey)}. Your wallet shows the same sentence as before. Signing costs no gas.` : tr("Your wallet shows the same sentence as before. Signing costs no gas."))), h("span.r", fresh ? "next" : "")),
      other
        ? h("li.wait", icon("ring"), h("div", tr("From tomorrow the new key signs for that identity."), h("span.sub", tr("The old key's past signatures stay in the record."))), h("span.r", ""))
        : h("li.wait", icon("ring"), h("div", tr("From tomorrow the new key signs. The old one stops."), h("span.sub", tr("Its past signatures stay in the record."))), h("span.r", ""))),
      // The button says where it goes: the wallet step, where the holder
      // picks the wallet ("Open MetaMask to sign" opened no
      // wallet).
      // What the old listing costs, said plainly, one code at a time
      // (three codes in one sentence).
      // Afterwards, in one thread (three codes and two
      // accounts lost every reader).
      // The rest behind its How? (the lede says what it
      // costs; 43 words over the button).
      other && me && acct && listsKey(g, me) ? howBox(tr`That identity still lists key ${keyCode(me.key.pubkey)}, so its share there goes unsigned until a wallet of that identity removes it in Keys.`, "keys", "lost", tr("The old identity")) : null,
      // The account the holder may think of as another.
      other ? howBox(tr("A second wallet in your identity is the same identity, so it needs no new key."), "keys", "authorize", tr("Another wallet of yours")) : null,
      // Pressing Cancel now changes nothing.
      fresh ? h("p.cap.mt8", tr("Nothing changes until your wallet signs.")) : null,
      h("div.btns.mt16", fresh ? btn(tr("Continue to your wallet"), { icon: "wallet", arrow: true, on: () => plan(other
        ? { variant: "move", account: null, keys: [[fresh.key_id, SHARE_TOTAL]], pubkeys: [fresh.pubkey], retire: me ? me.key.key_id : undefined, from: acct, replaces: me ? keyCode(me.key.pubkey) : undefined }
        : replacePlan(g, me, fresh, acct)) }) : btn(tr("Make the new key"), { icon: "key", on: make }),
        h("a.btn.btn-quiet", { href: "/keys", "data-nav": "" }, tr("Cancel"))),
      fresh ? terminalLink("Other ways to sign") : null);
  } else if (sub === "stop") {
    h1 = tr("Stop your keys.");
    // "Only a lost computer's key" keeps this computer's key alone, so only
    // where the authorization lists it (rc.20: on an old computer it would
    // have put its key back and stopped the new one's).
    const L = leaveKeys(S);
    const here = L.listed;
    const others = here ? g.keys.filter(([id]) => !me || id !== me.key.key_id) : L.others;
    const choice = others.length && here ? S.stopChoice || "all" : "all";
    // What the wallet signs for the choice made (the drop plan lists this
    // machine's key alone; the revoke plan lists none).
    // What the stop does from when, and nothing about old days ("a copy could still sign an old day" frightened every reader
    // here; How keys work says it).
    // What the wallet signs, then what follows ("to
    // stop, I sign 'these keys may sign'").
    // When it stops is What happens' line, said once (rc.10: the phone's
    // first screen said it three times, 105 of 90 words).
    lede = choice === "all" ? tr("Your wallet signs an authorization that lists no keys. It costs no gas.")
      : tr`Your wallet signs an authorization that lists only ${O.device}'s key, so the lost computer's key stops counting from tomorrow.`;
    const radio = (v, title, sub2) => h("button", { class: `radio${choice === v ? " on" : ""}`, type: "button", role: "radio", "aria-checked": choice === v ? "true" : "false", onclick: () => { S.stopChoice = v; A.rerender(); } }, h("span.rd"), h("div", h("b", title), h("span", sub2)));
    const tomorrow = st.today + 1;
    // One key: no choice to make, so no radio.
    main = h("div.card", h("span.label", others.length && here ? tr("Which keys?") : others.length ? tr("The keys it stops") : tr("The key it stops")),
      others.length && !here ? h("p.small", tr`${O.This}'s key ${onceListed(S, me) ? "is no longer" : "isn't"} in your authorization. This stops ${othersKeys(others.length)}, so no computer signs for your identity. You can start again later with a new key.`)
      : others.length ? h("div.radios.full", { role: "radiogroup", "aria-label": tr("Which keys to stop") },
        // What stopping costs, said plainly ("stops
        // validating" was a new verb, and read as harm on 6529.io).
        radio("all", tr("Every key"), tr`${O.device} and any other computer. No computer signs for your identity after that. You can start again later with a new key.`),
        radio("lost", tr("Only a lost computer's key"), tr`Keep ${O.device} signing, and stop the other computer's key.`))
        : h("p.small", me ? [tr("This stops "), h("b", tr`${O.device}'s key, `), keycode(me.key.pubkey), h("span", ", your identity's only key. You can start again later with a new key.")] : tr("This stops every key your identity has. You can start again later with a new key.")),
      h("hr.rule"), h("span.label", tr("What happens")),
      h("ul.list.tight",
        // P53 §6.2: an account counts only while its authorization lists a
        // key, so one with none leaves the list the day it counts ("stays on the daily list until Sun 22 Nov" was false).
        // The NFTs said once, on the next line.
        // Counting toward agreement, never "TDH counts" (
        // "leaves the daily list of accounts whose TDH counts" read as the
        // TDH on 6529.io stopping).
        h("li", icon("info", "g dim"), h("span", h("b", tr`From ${dayDate(tomorrow)}`), choice === "all" ? tr(" no key signs for your identity, so it stops counting toward each day's agreement.") : tr` only ${O.device} signs for your identity.`)),
        h("li", icon("checkc", "g ok"), h("span", h("b", tr("Your TDH, NFTs, funds and wallets don't change.")), tr(" Signatures already made stay in the record.")))),
      // On a computer the authorization leaves out, the button says whose
      // key it stops (rc.20).
      h("div.btns.mt22", btn(others.length && !here ? tr`Stop ${othersKeys(others.length)}` : tr("Continue to your wallet"), { cls: "btn-primary", icon: "wallet", on: () => plan(choice === "all" ? { variant: "revoke", account: acct, keys: [], after: here ? undefined : L.top ?? undefined } : { variant: "drop", account: acct, keys: mine ? [[mine.key.key_id, SHARE_TOTAL]] : [] }) }),
        h("a.btn.btn-quiet", { href: "/leave", "data-nav": "" }, tr("Pause signing instead"))),
      terminalLink("Do it from a terminal"));
  } else if (sub === "add") {
    h1 = tr("Add a computer.");
    const cur = g ? g.keys.filter(([id]) => !me || id !== me.key.key_id).length : 0;
    if (me && listsKey(g, me)) {
      // Opened on a computer whose key is already in the authorization
      // (B50: "these look like action steps but they are not"):
      // what to do on the other computer, in plain text, then the controls
      // that act here.
      lede = tr("Each computer has its own key. Add the other computer's key here and choose each computer's share of your identity.");
      const E = S.addEdit || (S.addEdit = splitInit(S, g, []));
      main = [h("div.card", h("span.label", tr("On the other computer")),
          h("ol.plainsteps.numbered",
            // rc.9: the fold's own name (it was renamed in rc.7), and the
            // first screen at 390 within its 90 words.
            h("li", tr("Install the validator and run its setup until it has made its key.")),
            h("li", tr("At the Authorize step, under Other ways to sign, open “Another computer that runs the validator” and paste this wallet's address:"), h("div.copyrow.mt8", h("span.mono", g.account), h("button.btn.btn-sm.btn-ghost", { type: "button", onclick: async () => { const ok = await copyText(g.account); A.flash(ok ? tr("Copied.") : tr("Couldn't copy here."), !ok); } }, tr("Copy")))),
            // A join code, never a "key code" (the key's
            // code is its 8 characters, and a reader feared copying a key).
            // What a join code holds ("a key has halves?").
            // What a join code is, where it is first named.
            // "scared to paste the wrong thing": the box
            // says so if it isn't one (grant.js readJoinCode).
            h("li", tr("The other computer shows its join code. Paste it in the Join code box here. This page says so if it isn't one."))),
          // The second way folded, so the page shows one (
          // readers asked which of the two to use), inside the card it is
          // about (14 Nov: a fold alone under the page).
          // Both choices that step offers (grant.js keepChoice: "adds its key" beside "the newest replaces the last").
          h("details.ways.mt12", h("summary", tr("Another way")), h("p.small.mt8", tr("Or sign on the other computer instead. At its Authorize step, connect a wallet of this identity. The page then asks whether to add that computer's key to your keys or replace them with it.")))),
        h("div.card.mt20", h("span.label", tr("Here")), splitEditor(S, A, E, { label: tr("Review and sign"), onDone: (keys, pubkeys) => { S.grantPlan = { variant: "edit", account: E.account, keys, pubkeys, version: E.version, adding: true }; A.go("/grant"); } }))];
    } else {
      // What a share means is Keys' How? (lean, docs/ui-words.md).
      lede = tr("This computer made its own key. One wallet signature adds it to your identity, next to your other computer's key.");
      main = h("div.card.you", h("span.label", tr`On the new computer: ${O.device}`), h("ul.checks",
        h("li", { class: me ? "done" : "now" }, icon(me ? "checkc" : "key"), h("div", tr`${O.device} made its key`, h("span.sub", me ? keycode(me.key.pubkey) : tr("Make it first in setup."))), h("span.r", me ? "done" : "")),
        h("li", { class: g ? "done" : "now" }, icon(g ? "checkc" : "ring"), h("div", tr("Read your current authorization from the network"), h("span.sub", g ? `#${g.auth_version} lists ${plural(cur || g.keys.length, "key")}. You copy nothing from the other computer.` : tr("Connect your wallet, and the validator reads the network's copy for your identity."))), h("span.r", g ? "done" : "")),
        h("li.now", icon("wallet"), h("div", `Sign authorization #${g ? g.auth_version + 1 : 2} with both keys`, h("span.sub", tr`Your other computer keeps signing its share, and ${O.device} signs its share from tomorrow. You choose the split in the next step.`)), h("span.r", "next"))),
        h("div.btns.mt16", btn(tr("Continue to your wallet"), { icon: "wallet", on: () => plan({ variant: "add", account: acct, keys: mine ? [[mine.key.key_id, 1]] : [], keep_current: true }) })));
    }
  } else {
    // Lean (docs/ui-words.md): the headline says who signs for the
    // account; how keys work is on Help (Your keys and their shares).
    h1 = tr("Your keys.");
    lede = null;
    const R = record(S);
    const from = countsFrom(S);
    const qd = keyDays(S, st.today - 6, st.today, true);
    const listed = listsKey(g, me);
    // Both dates where they differ: when the authorization counts from, and
    // when this key first signed ("since Mon 19 Oct" for
    // a key that first signed on Thu 22 Oct).
    const day1 = networkFirstDay(S);
    // The node keeps the key's first signed day across pruning
    // (KeyView.first_signed_day); the records in memory are the fallback.
    const first = me && me.first_signed_day != null ? me.first_signed_day : R.first;
    const founder = from != null && day1 != null && from <= day1 && first === day1;
    // Two facts at most (four facts and an orphaned "Nov"
    // at 390), and "Signing" only once this machine can sign: one still
    // fetching or checking the history can't ("Signing ·
    // counts from Mon 19 Oct" on a Mac that could not sign yet).
    const ds = derive(S).state;
    // Never from Today's state alone, which Tor, the clock or a pause can
    // mask: without the history it can't sign (LB14).
    const canSign = first != null || (historyHeld(st) && !["launch", "joining", "netfirst", "syncing", "ready", "authorized", "empty", "nokey"].includes(ds));
    // Of how many ("12 days signed" from Mon 2 Nov read
    // as 13), one count since the first signature; within a week the seven
    // markers below say it already (two counts
    // for one key).
    // One count per key ("12 of 13 days signed"
    // beside "7 of the last 7 days signed"): the seven markers keep theirs,
    // the whole record is on History and This computer.
    const sinceWords = (when) => tr`Signing since ${when}`;
    // The node's one answer, never read from Today's state, which another
    // state can mask (LB14).
    const noHistory = !historyHeld(st);
    // Not on the day's list though authorized (NOT_COUNTED): Today says
    // why (NO_TDH_WORDS).
    const notCounted = !!me && me.standing === "NOT_COUNTED" && !me.granted_for;
    const standing = !me || me.excluded_until != null ? ""
      : me.elsewhere ? "Stopped · it also signed on another computer"
      // rc.26: listed only by a wallet that left the account, never "sign
      // again" (the card above says what to do).
      : notCounted && me.departed_only ? "Not counted · only an old authorization from a wallet that left your identity lists it"
      // Why, where the node says (rc.10; Today says it in full).
      : notCounted ? `Not counted today · ${{ NOT_IN_ACCOUNT: "the wallet that signed holds no TDH", ACCOUNT_FULL: "its wallet isn't in your identity", REPLACED: "a newer authorization leaves it out" }[(authNote(me) || {}).why] || "sign again with a wallet of the identity that holds your TDH"}`
      : (me.granted_for || (listed && from != null && from <= st.today)) && canSign
        ? (founder ? sinceWords("day one") : first != null ? signingSince(me && me.first_signed_day != null ? me : null, first) : `Signing from ${dayDate(from)}`)
        // One date, the first signature's, never "counts from" beside it
        // (two dates for one key).
        // The first signature's day, the role chip saying what it is until
        // then (B76).
        // The days line says when and why that day (B92).
        : listed || me.granted_for ? (from != null && from > st.today ? "" : noHistory ? firstSignShort(S) : `First signature ${from != null ? dayDate(Math.max(from, st.today)) : tr("the next day")}`) : "Not authorized yet";
    // The machine's other keys: after a replacement the old one still
    // signs today (Keys hid it).
    // A key the newest authorization lists is a row of its own (rc.10).
    const olds = st.keys.slice(1).filter((k) => !listsKey(g, k) && (k.granted_for || COUNTED_NOW.includes(k.standing) || k.last_signed_day != null || k.departed_only || k.unlisted));
    // rc.26: a key only wallets that left the account list can't count for
    // it again: Retire, after a confirm step. Never the key that counts for
    // the account (one counting for a wallet that left may go).
    // A key this computer signs with for another account of the holder's
    // (keys of two accounts on one computer): said as that, never as a
    // previous key that stops (rc.26).
    const acctWallets = (st.account && st.account.wallets_known && st.account.wallets) || [];
    const forOther = (k) => !!(k.granted_for && !retirable(S, k) && !isDeparted(S, k.granted_for) && acctWallets.length && !acctWallets.some((w) => sameKeyId(w, k.granted_for)));
    const oldRow = (k) => h("div.keyrow.old.mt16", h("span.face", icon("key", "")),
      h("div.grow", h("h3.h3", forOther(k) ? tr("A key for another identity") : tr("Its previous key")), h("div.row.wrapgap.mt4", keycode(k.key.pubkey), h("span.cap", forOther(k) || (k.granted_for && isDeparted(S, k.granted_for)) ? tr`Signs for the identity of ${short(k.granted_for)}` : retirable(S, k) && k.granted_for ? tr("Signs for another identity") : k.granted_for && !listsKey(g, k) ? tr("Signs today; stops after today") : k.granted_for ? tr("Signing") : k.last_signed_day != null ? tr`Stopped · last signed ${dayDate(k.last_signed_day)}` : tr("Not signing"))),
        retirable(S, k) ? retireBlock(S, A, k) : null));
    // Every key of the account, with its share and its days (B24, B47).
    const counts = !!(me && !notCounted && (me.granted_for || (listed && from != null && from <= st.today)));
    // Computers, not keys: this one's keys count once (rc.10).
    const nk = g ? g.keys.filter(([id]) => !st.keys.slice(1).some((k) => String(k.key.key_id).toLowerCase() === String(id).toLowerCase())).length : 0;
    const excludedNow = !!(me && me.excluded_until != null);
    // Headlines of 8 words that state the state ("Your keys." over an excluded key stated nothing).
    if (me && excludedNow) h1 = tr("This key can't sign again.");
    // 0.31.7: with two or more accounts here, the one shown, by its name
    // ("This computer signs for Kids' wallet.").
    else if (me && counts && canSign && listed) { const whom = S.family ? S.family.name : "your identity"; h1 = nk > 1 ? tr`${nk} computers sign for ${whom}.` : tr`${O.This} signs for ${whom}.`; }
    else if (me && listed && from != null && from > st.today && !noHistory) h1 = tr`${O.This} signs from ${dayDate(from)}.`;
    const waits = !!(me && listed && noHistory && first == null);
    main = [keysNotice(S), me ? accountKeys(S, A, { qd, from, standing, counts, waits, olds: olds.map(oldRow) })
      : h("div.card", h("p", tr`${O.This} has no key yet.`), btn(tr("Make one"), { href: "/setup/key", icon: "key" })),
      // Until its first signature, how close it is to signing
      // (2026-11-01): the bar and the step it is on, every step on Today.
      // The first signature's day is the key's own line here (rc.10:
      // said once).
      me && first == null && (listed || me.granted_for) ? readyBrief(S, ".mt20", { noReadyDate: true }) : null,
      voidedCard(S),
      // rc.16: where this computer's chain authorization is
      chainKeysCard(S)];
  }
  const out = mainOf(page([h("span.label", tr("Keys")), dayTag(S, st.today)], h1, lede),
    // The keys list wider than the facts beside it (B70).
    // How keys work inside the account card on a step's page (14
    // Nov: a link alone under the card).
    h("section.split.keyssplit", h("div", main), h("aside", accountCard(S, sub ? howKeys(".mt12", sub === "stop" ? "lost" : null) : null),
      // Stop lives here, a step away from the key row, and
      // not on the Stop page itself.
      // One name for it everywhere: "Stop a lost computer's key"
      // (three names for one page).
      // Said for the page it is on ("go to Keys" on Keys).
      // Lean: the reassurance and the way; where else it can be done is on
      // the Stop page.
      // Only on Keys itself: a step of Replace, Move or Add needs no other way
      // out on its page (UI-04: 177 words on Move's first screen).
      sub ? null : h("div.card.mt16", h("span.label", tr("If a computer is lost")), h("p.small", tr("Its key can't move your NFTs or funds.")), h("a.small", { href: "/keys/stop", "data-nav": "" }, tr("Stop a lost computer's key "), icon("arrow", "g"))),
      // 0.31.7: the accounts on this computer, where there are two or more
      // (family.js accountsCard); with one, the one way in to adding
      // another (family.js addLink).
      sub ? null : accountsCard(S, A) || addLink(S),
      null)));
  return { top: { on: "keys" }, main: out, tab: "keys", title: tr("Keys") };
}

// ---------------------------------------------------------------- History
// The month as a calendar: weekdays, a slot per day, the days ahead empty
// (two tiles in a card of air).
const WD = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
// The month shown is the network's first while it is ahead
// (release night showed October, a month before the
// network); a day before day one, or before the key counted, is a plain
// date with no seat (dashed seats read as days missed);
// day one is marked.
export function historyMonth(S) {
  const st = S.status;
  const d1 = networkFirstDay(S);
  return d1 != null && st.today < d1 ? d1 : st.today;
}
function monthGrid(S, month, voidFrom = null) {
  const st = S.status;
  const ref = historyMonth(S);
  const d1 = networkFirstDay(S);
  const start = (() => { const d = new Date(ref * DAY * 1000); return Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 1000 / DAY); })();
  const monthEnd = (() => { const d = new Date(ref * DAY * 1000); return Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1) / 1000 / DAY) - 1; })();
  // The month up to the end of the week it is in (18 empty
  // circles for the weeks ahead); a Monday-first grid.
  const weekEnd = ref + (6 - ((new Date(ref * DAY * 1000).getUTCDay() + 6) % 7));
  const end = Math.min(monthEnd, weekEnd);
  const lead = (new Date(start * DAY * 1000).getUTCDay() + 6) % 7;
  const byDay = new Map(month.map((x) => [x.day, x]));
  const firstSig = firstSigned(S);
  const cells = [];
  for (let i = 0; i < lead; i++) cells.push(h("span.mg-blank", { "aria-hidden": "true" }));
  for (let d = start; d <= end; d++) {
    const x = byDay.get(d) || { day: d, st: d > st.today ? "ahead" : "pre", today: d === st.today };
    const plain = (d1 != null && d < d1) || (x.st === "pre" && !x.today);
    const one = d1 != null && d === d1;
    // Every day its numeral, day one and the first signature marked under
    // the tile (day one had no "1" and sat on the 8).
    // Day one in two words that fit a seventh of the card; the caption
    // under the grid says it was before the first signature ("Day one, before your first signature" ran off the card).
    // A day signed after a key signed twice says it isn't counted (P53
    // §13.1).
    const voided = voidFrom != null && d >= voidFrom && x.st === "signed";
    // The network's, in two words (rc.8: "Day one" on 1 Nov read
    // as the holder's own first day).
    const mark = one ? "Network began" : voided ? "not counted" : firstSig === d ? "First signature" : null;
    cells.push(h("div", { class: `mg-day${one ? " dayone" : ""}${mark ? " marked" : ""}${voided ? " void" : ""}${x.st === "held" ? " held" : ""}` }, h("span.mg-n", String(new Date(d * DAY * 1000).getUTCDate())),
      plain ? h("span.mg-plain", { "aria-hidden": "true" }) : quilt([x], true), mark ? (one ? h("span.mg-mark.two", h("span", tr("Network")), h("span", "began"))
        : h("span.mg-mark", firstSig === d && !one && !voided ? [icon("sparkle", "g"), " first"] : mark)) : null));
  }
  const before = d1 != null && firstSig != null && firstSig > d1 && d1 >= start && d1 <= end;
  // The grid is data a holder scans (docs/ui-words.md: counted apart).
  return [h("div.monthgrid", { "data-words": "data" }, WD.map((w) => h("span.mg-wd", w)), cells),
    // Why the first signature came the day after (the
    // collector expected to sign day one).
    // Day one is marked on the grid; the line says why the first signature
    // came later, in fewer words (UI-04: History was 257 words closed).
    before ? h("p.cap.mt8", tr`${machine(S).This} first signed on ${dayDate(firstSig)}, once it had the network's history.`) : null];
}

// Every alert the node raises, in the page's words: what happened and
// whether the holder does anything ("class C", "the
// signer refuses a second root" and "a program error" reached holders).
// "this computer" is said in the machine's own word (alertText).
// Where to report a fault, said whole ("report it as
// 6529.io/validator says" left readers asking where).
const REPORT = `report it ${REPORT_WHERE}`;
// The release's horizon is said in one place only: the node's own
// UPDATE_DEADLINE alert, from 48 hours before it with a newer release
// listed (views.js horizonAlert; rc.25: the date-first lines of
// every page, "… until Tue 1 Dec", read as confusing).
// The deadline needs the holder only once there is something to install
// (views.js deadlineNeeds, which Today's action slot reads too).
// A week without a signature, said the same on History and Leave (P53
// §6.2: the next signature puts the account back on the list).
// "the daily list", and "does leaving it hurt my TDH?".
// "which counts the same day" left every reader asking
// the same day as what, and "Your TDH on 6529.io never changes" read as
// false (it grows every day). The account counts again on the day it next
// signs (P53 §6.2: it voted if it signed that day or in the 7 before).
// Today's words (views.js WEEK_WORDS).
export const WEEK_OFF = WEEK_WORDS;
// A Mac whose validator was set up in Terminal as a system service
// (docs/install/macos.md): its data folder is in /Library, where the app
// keeps it in the holder's own Library.
export function macService(S, O) {
  const pl = (S.setup && S.setup.places) || {};
  return O.os === "mac" && /^\/Library\//.test(String(pl.data_dir || ""));
}

// That the validator starts again by itself, in this system's words
// ("does it keep working after a restart?").
export function startsAgain(S, O) {
  if (isTest(S)) return "";
  if (O.os === "mac" && !macService(S, O) && !O.rack) return "The validator service starts again by itself when you log in after a restart. ";
  return `The validator service starts again by itself when ${O.this} starts. `;
}
const REPORT_UNSIGNED = "This computer couldn't sign its daily report, so the report wasn't sent. Its signature for the day isn't affected, and you don't need to do anything.";
// An alert that fixes itself, once it has lasted past the time it fixes
// itself in (AFTER_HELD): what has gone on, and the
// one step.
const HELD_WORDS = {
  PANIC: `**Part of the validator has kept hitting a program error for more than a day.** It restarts that part each time. Please ${REPORT}.`,
  // An answer that failed the checks, or Ethereum's data that won't open:
  // one line true of both.
  DATA_SOURCE: `**This computer hasn't been able to read Ethereum's data for more than a day.** It keeps trying. Please ${REPORT}.`,
  NODE: `**Part of the validator has failed for more than a day.** It keeps trying. Please ${REPORT}.`,
  ROSTER: `**This computer hasn't built the day's list of identities for more than a day.** It keeps trying. Please ${REPORT}.`,
  CERTIFICATE: `**This computer hasn't put the day's certificate together for more than a day.** It keeps trying as signatures arrive. Please ${REPORT}.`,
  HISTORY_IMPORT: `**This computer hasn't taken in the history for more than a day.** It tries again every hour. Please ${REPORT}.`,
  // Raised after 15 minutes of trouble in this computer's own checks of
  // its onion address (node-net onion_health ALERT_AFTER), held once it
  // has lasted a day (node-api alerts.rs AfterHeld): the checks and the
  // time, never other validators' reach (the address can still answer
  // some of them).
  ONION_UNREACHABLE: `**This computer's own checks of its onion address have been failing for more than a day, so other validators may not be able to connect to it that way.** It keeps setting it up again. Please ${REPORT}.`,
  NO_PEERS: "**No other validator has been connected for more than an hour.** Without one, this computer can't send its signature or hear the others'.",
  NO_MESH: "**For more than three hours no validator has passed signatures straight to this computer.** Restart the validator service.",
  COMPUTE_STUCK: `**This computer hasn't worked out the day for more than a day.** It keeps trying. Please ${REPORT}.`,
};
// CLOCK at AL3: the clock can't be checked against Ethereum's servers.
const CLOCK_UNCHECKED = "This computer can't check its clock yet, so it doesn't sign. It tries again by itself. You don't need to do anything.";
const CLOCK_UNCHECKED_HELD = "**This computer hasn't been able to check its clock against Ethereum's servers for more than an hour, so it doesn't sign.** Check its internet connection.";
// SIGNER_STATE at AL2: the signer failed for a reason it retries.
const SIGNER_RETRY = "This key's signing record couldn't be used that day, so it didn't sign. The validator tries again by itself. You don't need to do anything.";
const ALERT_WORDS = {
  // Excluded from what, said plainly ("banned?").
  // How long in plain lengths ("longer" meant nothing;
  // protocol exclusion.rs EXCLUSION_LADDER 30, 365, 1,461).
  KEY_EXCLUDED: ["bad", "alert", "**The network doesn't count your identity for now.** One of your keys signed two different results for one day. That lasts 30 days, or a year or more if it happened before in the past two years. A new key lets your identity sign again after that.", "Make a new key", "/keys/replace"],
  // The stop (rc.8): this computer's key also signed on
  // another one. Today says what it saw and what to do.
  KEY_ELSEWHERE: ["bad", "alert", "**This computer stopped signing.** Its key also signed on another computer.", "What to do", "/"],
  // The button says what to do, so the sentence doesn't (14 Nov).
  KEY_BARRED: ["bad", "alert", "This key was in the authorization of an excluded identity, so it never counts for that identity again.", "Make a new key", "/keys/replace"],
  // What the node raises it for (driver.rs: more than one certificate for
  // the day, whichever this computer signed), never "your result differs"
  // (false on a day this computer signed the agreed one).
  SPLIT: ["dim", "ring", "Validators signed more than one result for this day. That isn't a fault, and you don't need to do anything. Both results stay public.", "See both results", null],
  // Agreed, the word every row uses; what the public results are for.
  ROOT_NOT_STRONG: ["dim", "ring", "Another result was agreed and this computer's wasn't. That isn't a fault, and you don't need to do anything. Both results stay public, so the validator's developers can compare them.", "See both results", null],

  // What the node raises it for (driver.rs: its own vote failed
  // validate_vote; it stays in own_votes, so the outbox still sends it, and
  // other validators refuse it), and what follows (merge:
  // "it wasn't sent" was false).
  // "what did my computer sign, and why would it fail?".
  OWN_VOTE: ["dim", "ring", "This computer caught a fault in its own signature for the day, so the signature doesn't count. It signs again tomorrow, and you don't need to do anything.", null, null],
  HISTORY_MISMATCH: ["dim", "ring", "A history another validator sent didn't give the agreed result here, so this computer didn't use it. It's asking other validators. You don't need to do anything.", null, null],
  // "Held back. Its two programs disagreed, so
  // it didn't sign. Nothing to do."
  DUAL_RUN_MISMATCH: ["dim", "info", "**Held back.** This computer's two TDH programs got different results, so it didn't sign. You don't need to do anything. It tries again the next day.", null, null],
  // Did it sign once, and why would it differ (
  // "so it already signed something wrong?").
  NONDETERMINISM: ["dim", "info", `**Held back.** This computer worked the day out twice and got two different results, so after its first signature it signed nothing more that day. You don't need to do anything. If it happens again, ${REPORT}.`, null, null],
  SIGNER_STATE: ["bad", "alert", SIGNER_STATE_WORDS, "Replace this key", "/keys/replace"],
  // Where the setting is: alertText adds this system's place for it.
  CLOCK: ["bad", "alert", "This computer's clock is off, so it won't sign. Turn on automatic time.", null, null],
  // WEIGHT_BASIS is gone: no node raises it (
  // B76's dead code).
  // Today's and Welcome's words and button.
  TOR_BLOCKED: ["bad", "alert", "**Tor is blocked on this network.** Bridges may help.", "Add bridges", "/settings#privacy"],
  // The proxy Tor goes through doesn't answer while Tor isn't connected
  // (node: TOR_PROXY; tor.use PROXY_DOWN, or under the relay fallback,
  // where Tor still carries the Ethereum calls); Settings' row.
  TOR_PROXY: ["bad", "alert", "**The proxy for Tor isn't answering.** Open the program that runs it, or stop using it.", "Change the proxy", "/settings#privacy"],
  // B139: bridge lines the start left out (node-net bridges/held.rs);
  // Settings names them and removes them in one click.
  BRIDGE_LINE: ["bad", "alert", "**Tor skips a bridge line it can't use.** The validator runs without it.", "Remove it", "/settings#bridges"],
  // Tor refused a folder (p2p tor/storage.rs): the node's own words name
  // the folder, what is wrong and the command (alertText).
  TOR_FOLDER: ["bad", "alert", null, null, null],
  // The log can't be written: the node's words name the folder (validator
  // run.rs log_problem).
  LOG: ["bad", "alert", null, null, null],
  // Ethereum's data won't open: the node's words say what to do.
  DATA_STORE: ["bad", "alert", null, null, null],
  // The 6529 chain stopped on this computer (node-api chain_off.rs): the
  // node's words say what it costs, that daily TDH signing goes on and
  // what happens next. A note when the next update fixes it by itself (history).
  CHAIN_OFF: ["bad", "alert", null, null, null],
  // An epoch whose chain duties this computer couldn't work out (node-api
  // chain_off.rs unplanned): the node's words say what failed and that
  // daily TDH signing goes on.
  CHAIN_UNPLANNED: ["bad", "alert", null, null, null],
  // This computer's turns to make a chain block with no block of its own
  // on the chain, two in a row or enough of the last day's (node-api
  // chain_off.rs turns_missed): the node's words say how many of how many,
  // why, what to do, and that daily TDH signing goes on (alertText).
  CHAIN_TURNS_MISSED: ["bad", "alert", null, null, null],
  // A chain block signed with one of this computer's keys by another
  // computer (node-api chain_off.rs key_elsewhere): the node's words name
  // the slot and say to stop the other computer.
  CHAIN_KEY_ELSEWHERE: ["bad", "alert", null, null, null],
  // A chain held back an hour at a block applying a TDH day this validator
  // doesn't hold (node-api chain_off.rs day_missing): the node's words name
  // the day, say the chain can't apply it yet, and that daily TDH signing
  // goes on.
  CHAIN_DAY_MISSING: ["bad", "alert", null, null, null],
  // A chain key's signing record this computer couldn't check against the
  // chain at start (node-api chain_off.rs record_unchecked): the node's
  // words name the key, say it signs with its saved record, and the step.
  CHAIN_RECORD_UNCHECKED: ["bad", "alert", null, null, null],
  // A chain key waiting to hear from a peer before it signs (node-api
  // chain_off.rs key_waiting): the node's words name the key and say why.
  CHAIN_KEY_WAITING: ["bad", "alert", null, null, null],
  // A chain key that isn't signing on the chain (node-api chain_off.rs
  // key_idle): the node's words name the key, say why and give the step.
  CHAIN_KEY_IDLE: ["bad", "alert", null, null, null],
  // An Ethereum block the 6529 chain committed with another hash than this
  // computer reads (node-api chain_off.rs eth_head_differs, rule version 13).
  ETH_HEAD_DIFFERS: ["bad", "alert", null, null, null],
  // The TDH days on the chain under rule version 5 (node-api
  // tdh_alerts.rs): the node's words name the day, say what follows and
  // the step, to restart or report it if it lasts.
  TDH_DISAGREE: ["bad", "alert", null, null, null],
  ATTEST_MISSED: ["bad", "alert", null, null, null],
  TDH_DAY_LATE: ["bad", "alert", null, null, null],
  TDH_LISTS_WAIT: ["bad", "alert", null, null, null],
  // Settings that couldn't be read: back to the defaults, signing paused
  // until the holder has checked them (safety lane, node.rs SETTINGS).
  // The node's own record (which keys are stopped, the pause) couldn't be
  // read: the check is on Keys (node.rs SETTINGS).
  SETTINGS: ["bad", "alert", "**This computer couldn't read which keys are retired or stopped, so it paused signing.** Resume once your keys look right.", "Check your keys", "/keys"],
  ILLEGAL_TRANSITION: ["dim", "info", `Part of the validator was asked to do something its rules don't allow, and didn't. If it shows on two days in a row, ${REPORT}.`, null, null],
  // The day's work started again and again without a result (safety lane,
  // cycle machine): it keeps trying.
  COMPUTE_STUCK: ["dim", "info", "This computer started working out the day several times without a result. It keeps trying. You don't need to do anything.", null, null],
  // The node set Tor's unreadable saved state aside and started Tor fresh.
  TOR_STATE: ["dim", "info", "Tor's saved state on this computer couldn't be read, so the validator set it aside and started Tor fresh. You don't need to do anything.", null, null],
  // Today's word for it ("make final" here, "confirm"
  // on Today).
  WAITING_FINALITY: ["dim", "ring", "Waiting for Ethereum to confirm the day's last block. Every validator waits for it, and you don't need to do anything.", null, null],
  // Nothing for a holder without a node to do ("Add a
  // server" to a holder who has none).
  WAITING_SOURCE: ["dim", "ring", "Ethereum servers aren't answering. This computer keeps trying others, and you don't need to do anything. If you run your own Ethereum node, you can add it in Settings › Ethereum.", null, null],
  DATA_SOURCE: ["dim", "ring", "An Ethereum server gave an answer that didn't pass the checks, so this computer asks another. You don't need to do anything.", null, null],
  WAITING_HISTORY: ["dim", "ring", "This computer is checking the history. It signs nothing until its rebuild matches the network's result.", null, null],
  WAITING_WEIGHTS: ["dim", "ring", "This computer is computing the day before. It signs once that is done.", null, null],
  // The signing time by its hours (alertText), never "the window"
  // (what window?).
  OFFLINE: ["dim", "ring", "This computer didn't sign. It may have been off or asleep. You don't need to do anything.", null, null],
  WINDOW_CLOSED: ["dim", "ring", "This computer didn't sign in time. You don't need to do anything.", null, null],
  // A previous version may have recorded one of these notices.
  LIVE_GAP: ["dim", "ring", "An earlier version couldn't retrieve an external result. Your signatures are unaffected.", null, null],
  SCHEMA_PAUSE: ["dim", "ring", "An earlier version couldn't read an external result. Your signatures are unaffected.", null, null],
  // How the holder would know, and where to report.
  // "a program error in what signs for my account".
  PANIC: ["dim", "info", `Part of the validator hit a program error, restarted and carried on. You don't need to do anything. If it shows on two days in a row, ${REPORT}.`, null, null],
  // AL3 (driver.rs NO_PEERS): ten minutes alone; cleared
  // by the node once a peer connects.
  NO_PEERS: ["dim", "globe", "**No other validators connected.** Without one, this computer can't send its signature or hear the others'. It keeps trying. At home, Tor's first connection can take a few minutes.", "Add a validator's address", "/settings#peers"],
  NOT_GRANTED: ["dim", "info", "This key isn't in your authorization for the day.", null, null],
  // In an authorization that doesn't count (NOT_COUNTED):
  // replaced by another wallet's, or another account lists the key.
  NOT_COUNTED: ["bad", "alert", "**Your authorization doesn't count.** A newer one from another wallet in your identity replaced it, or another identity lists the same key.", "Sign again", "/setup/authorize"],
  // The account's authorization changed, and this computer didn't submit
  // it (safety lane, node grant_watch.rs): the node's words say what
  // changed (alertText), the step is the help topic's.
  GRANT_CHANGED: ["bad", "alert", null, "What to do", "/help/keys#wallet"],
  // The node's own codes for what the page read from messages before:
  // a wallet with no TDH, and a daily report not signed.
  NO_TDH: ["bad", "alert", NO_TDH_WORDS, "Sign again", "/setup/authorize"],
  REPORT_UNSIGNED: ["dim", "info", REPORT_UNSIGNED, null, null],
  // Two codes: the history taken from peers wasn't taken in
  // (it tries again every hour), or twice gave another result than the
  // release's record says, so the join stopped.
  HISTORY_IMPORT: ["dim", "info", `This computer couldn't take in the history other validators sent. It tries again every hour. If this shows for more than a day, ${REPORT}.`, null, null],
  HISTORY_STOPPED: ["bad", "alert", `**This computer stopped taking the history.** Twice its result for the agreed day differed from the release's record. It won't sign until a fixed release is out. Please ${REPORT}.`, null, null],
  // Every other code the node raises, in the page's words, so no engine
  // text reaches a holder ("class C", "a driver pass
  // failed", "no vote"): node-net's onion watch and votes mesh
  // (ONION_UNREACHABLE, NO_MESH), the location's note, the store, roster,
  // certificate and computation faults, and the reasons a day has no
  // result (P53 §13.2).
  ONION_UNREACHABLE: ["dim", "ring", "This computer's own checks of its onion address are failing right now, so other validators may not be able to connect to it that way. The validator sets it up again by itself. Validators that reach it another way aren't affected, and you don't need to do anything unless this lasts more than a day.", null, null],
  NO_MESH: ["dim", "ring", "Other validators are connected, but none of them passes signatures straight to this computer, so theirs may reach it later. If this lasts more than three hours, restart the validator service.", null, null],
  LOCATION: ["dim", "info", "The validator couldn't find its country by itself. Signing isn't affected.", "Pick your country", "/settings#privacy"],
  STORE: ["dim", "info", "Part of this computer's saved record couldn't be read. The validator gets it again from other validators or computes it again. You don't need to do anything.", null, null],
  NODE: ["dim", "info", `Part of the validator hit an error and tries again by itself. If it shows on two days in a row, ${REPORT}.`, null, null],
  ROSTER: ["dim", "info", `This computer couldn't build the day's list of identities, and tries again by itself. If it shows on two days in a row, ${REPORT}.`, null, null],
  CERTIFICATE: ["dim", "info", `This computer couldn't put the day's certificate together from the signatures it holds, and tries again as more arrive. If it shows on two days in a row, ${REPORT}.`, null, null],
  COMPUTE: ["dim", "info", `Part of the validator hit a problem working out the day and is trying again. Nothing wrong was signed. If it shows on two days in a row, ${REPORT}.`, null, null],
  UNKNOWN_FORMAT: ["bad", "alert", "Ethereum's data for the day came in a form this release can't read, so this computer didn't sign. Settings › Updates says when a release that can read it is out.", "Update", "/update"],
  INPUT_INVALID: ["dim", "info", `The Ethereum data for the day didn't pass this computer's checks, so it didn't sign. If it happens again, ${REPORT}.`, null, null],
  READS_MISSING: ["dim", "info", `Some of the Ethereum data for the day couldn't be read, so this computer didn't sign. If it happens again, ${REPORT}.`, null, null],
  EXCLUDED: ["dim", "info", "The network doesn't count your identity's signatures for now, so this key didn't sign.", null, null],
  // The release check's (node/src/updates.rs): words from the node's view
  // (updateWords), the row a link to Update. A newer release is a quiet
  // note; urgent, unsafe and the deadline need the holder. The red strip
  // already says urgent and unsafe, so they light no nav dot (needsYou).
  UPDATE_AVAILABLE: ["dim", "down", null, null, "/update"],
  UPDATE_URGENT: ["bad", "down", null, "Update", "/update"],
  UNSAFE_RELEASE: ["bad", "alert", null, "Update", "/update"],
  UPDATE_DEADLINE: ["you", "down", null, "What to do", "/update"],
  // rc.27: a key of the account on another computer stopped (views.js otherKeyStoppedText).
  OTHER_KEY_STOPPED: ["you", "alert", null, "See your keys", "/keys"],
};
const UPDATE_CODES = ["UPDATE_AVAILABLE", "UPDATE_URGENT", "UNSAFE_RELEASE", "UPDATE_DEADLINE"];
// The TDH days on the chain under rule version 5 (node-api tdh_alerts.rs).
const TDH_CODES = ["TDH_DISAGREE", "ATTEST_MISSED", "TDH_DAY_LATE", "TDH_LISTS_WAIT"];
// NO_PEERS from the node's own record of it (T12): what the dials met
// (status.net.alone), and, when Tor works but none of the validators this
// computer knows can be reached through it, the words the Network page and
// Today say too (views.js onionsOnly, onionWords); after this spell's
// second Tor restart, how to restart the validator.
export { onionsOnly };
const NO_PEERS_HEAD = "**No other validators connected.**";
const NO_PEERS_CAUSE = {
  TOR_NOT_READY: "Tor isn't connected yet, so no validator can be reached.",
  ASLEEP: "This computer was asleep and is connecting again.",
  NOT_FOUND: "The validators it knows don't answer at their onion addresses right now.",
  REFUSED: "The validators it reached closed each connection as it opened: they may be full.",
  OTHER_NETWORK: "The validators it reaches are on another network: this release may be out of date.",
  TIMEOUT: "Connections to the validators it knows time out.",
};
// How to stop and start the validator where this page runs: run outside a
// service (`validator run` in a terminal: the run's progress record, read
// once a minute into S.build, says no service manager started it), stop
// it and run it again; else the app's menu labels (crates/app
// sm/window.rs service_text), or the service's command where there is no
// app (it needs root, as the service does), shown in its own box with a
// copy button (noPeersCommand). Where the page can't tell (no record, or
// an older node's without the field), it says the service's way.
const SERVICE_RESTART = "sudo validator service restart";
const outsideService = (S) => !!(S && S.build && S.build.under_service === false);
const inApp = (S) => { const O = machine(S); return O.os === "win" || (O.os === "mac" && !macService(S, O)); };
function restartAdvice(S) {
  if (outsideService(S)) return tr("If this lasts, stop the validator and run it again.");
  const O = machine(S);
  const menu = "If this lasts, stop and start the validator service: open the 6529 Validator icon's menu, choose Stop the validator service, then Start the validator service.";
  if (O.os === "win") return tr`${menu} Windows asks for permission first. Closing the app window doesn't restart it.`;
  if (inApp(S)) return tr`${menu} Closing the app window doesn't restart it.`;
  return tr("If this lasts, restart the validator service with this command in a terminal:");
}
// The command NO_PEERS's card shows in a box, where its words name one.
export function noPeersCommand(S) {
  return onionsOnly(S) && torRestarts(S).n >= 2 && !inApp(S) && !outsideService(S) ? SERVICE_RESTART : null;
}
export function noPeersWords(S) {
  const st = (S && S.status) || {};
  if (onionsOnly(S)) {
    const line = `${NO_PEERS_HEAD} ${onionWords(S)}`;
    return torRestarts(S).n >= 2 ? `${line} ${restartAdvice(S)}` : line;
  }
  const cause = st.net && st.net.alone && NO_PEERS_CAUSE[st.net.alone.cause];
  return cause ? tr`${NO_PEERS_HEAD} ${cause} Without one, this computer can't send its signature or hear the others'. It keeps trying.` : ALERT_WORDS.NO_PEERS[2];
}
// Whether an alert needs the holder is the node's word (alertNeeds, needsYou in views.js),
// which Today's action slot reads too.
// An alert's code and a day's own reason that name one event.
const sameEvent = (code) => (code === "WINDOW_CLOSED" ? "OFFLINE" : code);

// CHAIN_TURNS_MISSED's words with their first sentence bold: how many of
// its turns made no block, the row's headline, as other rows lead.
export function turnsMissedText(m) {
  const i = m.indexOf(". ");
  return i > 0 ? `**${m.slice(0, i + 1)}**${m.slice(i + 1)}` : m;
}

// An alert in words: the catalog's, or the node's own message when it reads
// as words, never engine text ("cycle 20744 waits: ...").
export function alertText(al, S) {
  const w = ALERT_WORDS[al.code];
  const O = S && S.status ? machine(S) : null;
  const mine = (t) => (O ? t.replace(/\bThis computer\b/g, O.This).replace(/\bthis computer\b/g, O.this) : t);
  // Past the time it fixes itself in, the node says it needs the holder
  // (needs_you): then never "You don't need to do
  // anything", and the step is to report it.
  // Tor works but no validator it knows answers through it: the node's own
  // restarts, and the service's after its second, however long it lasts
  if (al.code === "NO_PEERS" && onionsOnly(S)) return mine(noPeersWords(S));
  if (HELD_WORDS[al.code] && alertNeeds(al)) return mine(HELD_WORDS[al.code]);
  // The clock that can't be checked yet (AL3, the clock-trust hold): it
  // doesn't sign until it can; after an hour, the step.
  if (al.code === "CLOCK" && al.level === "AL3") return mine(alertNeeds(al) ? CLOCK_UNCHECKED_HELD : CLOCK_UNCHECKED);
  // A clock change can leave an immediate AL2 while the new offset is unknown.
  if (al.code === "CLOCK" && al.level === "AL2" && al.cycle_day == null && S?.status?.clock?.health === "UNKNOWN")
    return mine("This computer can't check its clock yet. It won't sign until it has compared its clock with Ethereum's servers.");
  // The signer's own error it tries again (driver.rs, AL2): no new key.
  if (al.code === "SIGNER_STATE" && al.level && al.level !== "AL1") return mine(SIGNER_RETRY);
  if (al.code === "KEY_EXCLUDED" && S && S.status) {
    const until = (S.status.keys || []).map((k) => k.excluded_until).find((x) => x != null);
    // The state first, then why and the one fix (
    // the alert ran to 30 words of cause).
    if (until == null) return ALERT_WORDS.KEY_EXCLUDED[2];
    return `**The network doesn't count your identity until ${dayDate(until)}.** One of your keys signed two different results for ${al.cycle_day != null ? dayDate(al.cycle_day) : "one day"}. A new key lets your identity sign again from then.`;
  }
  // The signing time by its hours ("the whole window").
  if (al.code === "OFFLINE" && S && S.status) return mine(`This computer missed the signing time, ${signingHours(al.cycle_day ?? S.status.today)}. It may have been off or asleep. You don't need to do anything.`);
  // Where automatic time is, on this system, in the
  // CLI's words (views.js clockFix; validator status.rs clock_fix).
  if (al.code === "CLOCK" && O) return mine(w[2].replace(/Turn on automatic time\.$/, clockFix(O)));
  // The daily report couldn't be signed (driver.rs, AL2): the day's
  // signature is unaffected, so no new key (
  // SIGNER_STATE_WORDS are for a missing record).
  // The node's own codes: a daily report not signed, a wallet
  // with no TDH (Today's words, never "isn't in your authorization").
  if (al.code === "REPORT_UNSIGNED") return mine(REPORT_UNSIGNED);
  if (al.code === "NO_PEERS" && S && S.status) return mine(noPeersWords(S));
  // rc.26: the key and the wallet the node names, and whether it still
  // asks for a signature (noteText).
  if (al.code === "NO_TDH" || (al.code === "NOT_COUNTED" && al.keys && al.keys.length)) return noteText(S || { status: { keys: [] } }, al);
  // The node's own words name the folder and what to do (p2p
  // tor/storage.rs; the log's, validator run.rs log_problem).
  // Own turns that made no block (node-api chain_off.rs turns_missed,
  // 0.31.1): the node's words, their first sentence (how many of how many)
  // bold, then why and what to do.
  if (al.code === "CHAIN_TURNS_MISSED" && al.message) return turnsMissedText(String(al.message));
  if ((al.code === "TOR_FOLDER" || al.code === "LOG" || al.code === "DATA_STORE" || al.code === "CHAIN_OFF" || al.code === "CHAIN_UNPLANNED" || al.code === "CHAIN_KEY_ELSEWHERE" || al.code === "CHAIN_DAY_MISSING" || al.code === "CHAIN_RECORD_UNCHECKED" || al.code === "CHAIN_KEY_WAITING" || al.code === "CHAIN_KEY_IDLE") && al.message) return String(al.message);
  // The TDH days on the chain (node-api tdh_alerts.rs): the node's words.
  if (TDH_CODES.includes(al.code) && al.message) return mine(String(al.message));
  if (al.code === "OTHER_KEY_STOPPED") return otherKeyStoppedText(S, al);
  // The node's words (grant_watch.rs words), their first sentence bold,
  // then who else it could be. Words of another shape never reach the
  // page: the first sentence alone stands in.
  if (al.code === "GRANT_CHANGED") {
    const m = grantIdentityWords(al.message);
    // A split, or a wallet that left, alone: Today's words, the parts by
    // their wallets (the row carries the date; within the page's budget).
    const one = grantSegments(m).length === 1 && /^(?:Your (?:account|identity) split|Wallets? \S[^.]* left your (?:account|identity))/.test(m) ? grantChangedWords(al) : null;
    if (one && one.lede) return `**${one.h1}** ${one.lede}${one.small ? ` ${one.small}` : ""} ${GRANT_CHANGED_WHO}`;
    const i = m.indexOf(". ");
    const said = /^(?:Your (?:account|identity)(?:'s authorization changed| has no authorization that counts| split)|Wallets? \S[^.]* left your (?:account|identity))/.test(m) && i > 0
      ? `**${m.slice(0, i + 1)}**${m.slice(i + 1)}`
      : "**Your identity's authorization changed, and it wasn't made on this computer.**";
    return `${said} ${GRANT_CHANGED_WHO}`;
  }
  // Past this release's horizon the day waits for Ethereum here for ever:
  // the step is to update, never "every validator waits" or a server to
  // blame (rc.25; after a restart it waits on WAITING_SOURCE).
  if ((al.code === "WAITING_FINALITY" || al.code === "WAITING_SOURCE") && S && pastHorizon(S, al.cycle_day)) return `**${PAST_HORIZON}** ${horizonStep(S)}`;
  if (w && w[2]) return mine(w[2]);
  if (UPDATE_CODES.includes(al.code)) return updateWords(al, S);
  // The node's own message for a code this page has no words for ("In a terminal, validator status shows it" sent holders to a
  // terminal they can't use).
  // Engine text ("cycle 20744 waits: ...") never reaches the page.
  const m = String(al.message || "").replace(/\.\s*$/, "");
  if (/^schema pause\b/i.test(m)) return ALERT_WORDS.SCHEMA_PAUSE[2];
  // Never "this page has no words for it" (the page
  // admitted it couldn't explain itself).
  // Never the node's own words either ("The
  // validator is waiting. It says: waiting for the certificate of cycle
  // …"): a code the page has no words for gets the same calm line.
  return tr`The validator raised an alert. If it stays more than a day, ${REPORT}.`;
}

// A release-check alert in the Update page's words, from the node's view
// when it names the same release; else the node's own message (plain
// English), its first clause bold.
function updateWords(al, S) {
  const m = String(al.message || "");
  // Up to the first ": " or ". " (a version's own dots stay inside).
  const bold = (t) => { const i = [t.indexOf(": "), t.indexOf(". ")].filter((x) => x > 0).sort((a, b) => a - b)[0]; return i ? `**${t.slice(0, i + 1)}**${t.slice(i + 1)}` : t; };
  const u = S ? updateView(S) : null;
  const cur = S ? runningVersion(S) : "";
  const latest = u && u.latest;
  // The newest release itself listed unsafe: never "install it".
  if (al.code === "UPDATE_AVAILABLE" && latest && m.includes(latest) && u.latest_unsafe) return `**${latest} is listed as unsafe.** ${sentence(u.latest_unsafe)} It isn't installed.`;
  if (al.code === "UPDATE_AVAILABLE" && latest && m.includes(latest)) {
    // What automatic updates do with it now, as the Update page says it.
    const refused = autoInstalls(S) ? autoRefused(S) : null;
    // The updater going back from it, or checking the release before:
    // its own sentence.
    if (autoBusyElse(S)) return `**${latest} is available.** ${u.auto.waiting_for}`;
    // The release the restart finishes, by name: a newer one may be
    // listed meanwhile.
    const to = restartFor(u.auto && u.auto.waiting_for);
    const paused = !!(S.status && S.status.signing_paused);
    const auto = imageRestart(u) || (u.install === "appimage" && autoNextStep(S) ? updateStep(S)
      : autoRestart(S) ? (to ? `${to} is installed. Restart Windows to finish installing it.` : restartStep(S))
      : autoNextStep(S) && u.auto.state === "INSTALLING" ? "It's installing by itself now."
        : autoStalled(S) || macStalled(S) ? stalledStep(S)
          // Paused: no vote to wait for.
          : autoNextStep(S) ? (paused ? (u.auto.state === "READY" ? "It installs by itself within 15 minutes." : "It installs by itself once it's downloaded.") : updateComesFirst(S) ? "It installs by itself." : "It installs by itself after the day's vote.")
            // After a way back nothing pushes the release that failed.
            : refused === "ROLLED_BACK" ? "It didn't run properly here, so this validator waits for the next release."
              : refused === "FAILED" ? "It didn't install here, so it doesn't install by itself."
                : refused === "REINSTALLED" ? "6529 Validator was installed again by hand here, so it doesn't install by itself. Update now installs it."
                  // Beside the horizon's line, never "when it suits you".
                  : horizonAlert(S) ? "Install it from the Update page."
                    : "Install it when it suits you.");
    // Installed, Windows' restart to come: that, by name.
    if (autoRestart(S) && to) return `**${to} is installed.** Restart Windows to finish installing it.`;
    // Paused: signing stays as the holder left it, never "keeps signing".
    // Past the horizon this release makes no daily signatures (it still
    // votes until the block that applies that day).
    return `**${latest} is available.** ${auto} ${paused ? tr("Signing stays paused until you resume it.") : tr`Until then ${cur} ${signsNoMore(S) ? "makes no daily signatures" : "keeps signing"}.`}`;
  }
  // The strip's step (views.js updateStep).
  if (al.code === "UPDATE_URGENT" && latest && m.includes(latest)) return `**${latest} is an urgent update.** ${u.reason ? `${sentence(u.reason)} ` : ""}${updateStep(S)}`;
  // One instruction on every page (History said "it
  // keeps signing" where Update said to pause now).
  // The row has its own Pause button (history: the
  // button was on a page to find).
  // The strip's own sentence (views.js
  // updateBanner), so History and the strip give one instruction.
  if (al.code === "UNSAFE_RELEASE" && u && u.unsafe_reason && m.includes(cur)) {
    // The step first, then why ("the step comes after
    // the threat"); the strip's step (views.js updateStep), which Update's lede says too.
    // rc.10: "pauses" only where pausing is the step (signsWrong).
    // With automatic updates on, a fixed release does install by itself.
    const auto = autoInstalls(S);
    return `**${cur} is listed as unsafe.** ${updateStep(S)} ${sentence(u.unsafe_reason)}${S.status && S.status.signing_paused ? "" : signsWrong(S) ? (auto ? tr(" Nothing pauses by itself.") : tr(" Nothing installs or pauses by itself.")) : auto ? "" : tr(" Nothing installs by itself.")}`;
  }
  // The horizon's one line: the node's own words, the step bold
  // (rc.25).
  if (isHorizonAlert(al, S)) return bold(m);
  // The list's deadline before its day, in the strip's words (the node's
  // carry the year, and "It's on" a release that may not be out yet).
  const due = S ? updateDue(S) : null;
  const now = S && S.now ? S.now() : 0;
  if (al.code === "UPDATE_DEADLINE" && u && due && now < due.at && m.includes(dayDate(dueDay(S)))) {
    const day = dayDate(dueDay(S));
    const busy = autoBusyElse(S) && u.newer && !backRestart(u.auto.waiting_for);
    return `${restartStep(S) ? `**${restartStep(S)}**` : autoHandles(S) ? autoSays(S, true) : busy ? `**${u.auto.waiting_for}**${restartedLine(u.auto.waiting_for) ? "" : ` ${CHECK_TAKES}`}` : autoWentBack(S) ? wentBackWords(S, true) : u.latest_unsafe ? `**6529 publishes the next release before ${day}.**` : `**Install a newer release before ${day}.**`}${due.reason ? ` ${sentence(due.reason)}` : ""}`;
  }
  return m ? bold(m) : tr("A new release is out. Settings › Updates says which.");
}

// History's days (rc.18): the last 30 as a strip of bars, one a
// day, and a row for each day this key could sign, a week of them in view.
const HISTORY_DAYS = 30;
const HISTORY_SHOWN = 7;
// The marks a bar, a row and the legend share, in the legend's order. A
// day counted is one whose certificate holds this key's signature and
// whose account's signatures count (keyDays' "counted", rc.10). Held back,
// not signed and not counted in the calendar's words and marks.
const DAY_MARKS = {
  counted: "signed and counted",
  pending: "not final yet",
  // Signed, and past the final time no final certificate is here (rc.26).
  unheld: "signed, result not held here",
  other: "signed another result",
  void: "not counted",
  held: "held back",
  miss: "not signed",
  open: "not yet",
  pre: "before this key counted",
  stopped: "after you stopped",
  unknown: "not known here",
};
// The marks that are a row of the list.
const DAY_ROWS = ["counted", "pending", "unheld", "other", "void", "held", "miss"];
// What two validators said of a day this computer holds no final
// certificate of, short, under History's network column: "Agreed, 29
// accounts, as two validators say" where they say more than 2/3 signed,
// else only how many signed, as views.js heardWords says it (their word
// that it fell short is not this computer's); null where fewer said
// (NetworkView.unheld).
export const heardShort = (u) => (u && u.heard_accounts != null ? (u.heard_strong ? `Agreed, ${plural(u.heard_accounts, "identity", "identities")}, as two validators say` : `${plural(u.heard_accounts, "identity", "identities")} signed, as two validators say`) : null);
// Bars enough for a date under each end of the strip.
const STRIP_ENDS = 8;
// Bars enough to fill the card's width (review, rc.18: a 29-day strip
// stopped short of its edge); fewer keep their own width.
const STRIP_FILL = 24;
// An event's short line and the rest: its own, else its bold lead or first
// sentence, said without the full stop as a row's words are.
function eventParts(y) {
  if (y.short) return [y.short, y.detail || ""];
  const t = String(y.text || "").trim();
  const b = t.match(/^\*\*([\s\S]+?)\*\*\s*([\s\S]*)$/);
  const [s, rest] = b ? [b[1], b[2]] : t.indexOf(". ") > 0 ? [t.slice(0, t.indexOf(". ") + 1), t.slice(t.indexOf(". ") + 2)] : [t, ""];
  return [s.replace(/\.$/, ""), rest.trim()];
}
// Where an event's link goes, in the place's own name.
const placeWord = (href) => (href === "/" ? tr("Today") : /^\/setup\/authorize/.test(href) ? tr("Authorize") : /^\/certificate\//.test(href) ? tr("The day's certificate") : /^\/update/.test(href) ? tr("Settings › Updates") : /^\/keys/.test(href) ? tr("Keys") : /^\/settings/.test(href) ? tr("Settings") : /^\/help/.test(href) ? tr("Help") : tr("Open"));
// The alerts a day's row says by itself: the day off, held back, another
// result, two results, not signed while excluded.
const DAY_SAYS = ["OFFLINE", "WINDOW_CLOSED", "DUAL_RUN_MISMATCH", "SPLIT", "ROOT_NOT_STRONG", "EXCLUDED"];
// One day: its mark, what this computer did (you, and why on a second
// line), and what the network did. The words are the old rows' own,
// shorter: "Signed, counted for your account" became "Signed and
// counted", the network's "Agreed · 29 accounts signed" "Agreed, 29
// accounts".
function historyDay(S, O, r, d, x) {
  if (x.endDay != null && d >= x.endDay) return { kind: "stopped" };
  const o = r ? ownKey(r) : null;
  const c = r ? mainCert(r) : null;
  const fin = !!c && isFinal(c);
  const results = r ? [r.certificate, ...(r.other_roots || [])].filter(Boolean).length : 0;
  const agreed = fin ? `${c.level === "STRONG" ? "Agreed" : "Not agreed"}, ${plural(c.signing_accounts, "identity", "identities")}` : null;
  const t = r && r.window ? r.window.final_at : d * DAY + 70200;
  // Past the final time with no final certificate here (this computer was
  // off, or none reached it), the network's result is not held here, never
  // "Not final yet" (rc.26, audit row 4); under it, what two validators
  // said of the day, where they did (NetworkView.unheld).
  const unheld = !fin && x.now >= t;
  const net = agreed || (unheld ? "Not held here" : `Final at ${hereFrom(t, d * DAY + 43200)}`);
  // Two results that day: said under the network's, once (the SPLIT alert).
  const two = fin && results > 1 ? `${results} results` : unheld ? heardShort(unheldOf(S, d)) : null;
  if (o && o.outcome === "SIGNED") {
    const voided = x.voidFrom != null && d >= x.voidFrom;
    // Not counted, said without blame, and why.
    // The exclusion's own alert is said here once it was seen (KEY_EXCLUDED,
    // acknowledged), with how long it lasts.
    const whyVoid = d === x.voidFrom ? "One of your identity's keys signed a second result this day." : `Your identity is excluded${x.exclUntil != null ? ` until ${dayDate(x.exclUntil)}` : ""}.`;
    if (voided) return { kind: "void", you: tr("Signed, not counted"), sub: whyVoid, net, two, t };
    // Signed, not final yet ("Signed Folded Dune. Final
    // at 20:30 here." at 09:57 read as done); past the final time, its
    // result not held here (rc.26).
    if (!fin) return { kind: unheld ? "unheld" : "pending", you: "Signed", sub: x.fsig === d ? tr("Your first signature.") : null, net, two, t };
    // Its signature in a certificate over another result than the most
    // signed one (Today's "Agreed on a result this Mac didn't sign"), or
    // signed and in none.
    if (o.in_certificate ? !ownRoot(r, c) : keyAgainst(r, c) === "SIGNED_OTHER") return { kind: "other", you: tr("Signed another result"), sub: null, net, two, t };
    if (!o.in_certificate) return { kind: "void", you: tr("Signed, not counted"), sub: tr("Its signature isn't in the certificate."), net, two, t };
    return { kind: "counted", you: tr("Signed and counted"), sub: d === x.firstIn ? (d === x.d1 ? tr("The network's first certificate, and yours.") : tr("Your first certificate.")) : null, net, two, t };
  }
  if (o && o.outcome === "NOT_SIGNED" && countable(x.ctx, d, o)) {
    // Held back ("Its two programs disagreed,
    // so it didn't sign").
    if (o.reason === "DUAL_RUN_MISMATCH") return { kind: "held", you: tr("Held back"), sub: tr("Its two TDH programs disagreed."), net, two, t };
    // A closed signing time alone cannot tell us whether the computer slept.
    const why = o.reason === "OFFLINE" ? tr("Off or asleep for the whole signing time.") : sentence(missWhy(O, o.reason, r, S));
    return { kind: "miss", you: tr("Not signed"), sub: why, net, two, t, reason: o.reason };
  }
  if (d === x.today) return { kind: "open" };
  // A day before this key counted (keyDays' "pre"), or one this node
  // holds no record of.
  return !r && x.ctx.from != null && d >= x.ctx.from ? { kind: "unknown" } : { kind: "pre" };
}

export function history(S, A) {
  const st = S.status;
  const O = machine(S);
  const recs = new Map();
  for (const r of [...(S.cycles || []), ...st.cycles]) recs.set(r.day, r);
  const start = (() => { const d = new Date(historyMonth(S) * DAY * 1000); return Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 1000 / DAY); })();
  // Days before this key could vote have no tile and no "no vote"
  //: keyDays leaves them out.
  const month = keyDays(S, start, st.today);
  const signed = month.filter((x) => x.st === "signed").length;
  const final = month.filter((x) => x.st === "signed" && x.final).length;
  const missed = month.filter((x) => x.st === "miss").length;
  const held = month.filter((x) => x.st === "held").length;
  const ctx = recordCtx(S);
  const me = st.keys[0];
  const g = latestGrant(S);
  const dl = deadline(S);
  const items = [];
  // The node's own deadline alert says it (UPDATE_DEADLINE): then this
  // line isn't added again. A node without the release check has none.
  // A fresh status can arrive before the separate History request. Include
  // new actionable alerts without duplicating an alert or losing acknowledgements.
  const historyAlerts = S.alerts || st.alerts || [];
  const missing = (st.alerts || []).filter((a) => alertNeeds(a) && !historyAlerts.some((b) =>
    (a.id ? a.id === b.id : a.code === b.code && a.cycle_day === b.cycle_day) && b.raised_unix >= a.raised_unix));
  const visibleAlerts = [...missing, ...historyAlerts.filter((a) => !a.id || !missing.some((b) => b.id === a.id))];
  const allAlerts = [...visibleAlerts, ...(st.alerts || [])];
  const nodeSaysDeadline = allAlerts.some((a) => a.code === "UPDATE_DEADLINE");
  const due = updateDue(S);
  // It needs the holder only once a newer release is listed ("1 needs you" with nothing to install yet).
  const dlNeeds = deadlineNeeds(S);
  if (dl.show && !nodeSaysDeadline) items.push({ k: dlNeeds ? "you" : "dim", ic: "down", when: `${dl.passed ? "Since" : "Before"} ${dayDate(dueDay(S))}`, text: `**Install the next release before ${dayDate(dueDay(S))}.**${due.reason ? ` ${sentence(due.reason)}` : ""}`, a: dlNeeds ? "What to do" : null, href: "/update", t: Infinity, alert: true, needs: dlNeeds });
  // One line per thing that happened (the missed day
  // listed twice, once from the alert OFFLINE, once from the day's own
  // WINDOW_CLOSED). An alert's code and a day's reason are one event.
  const seen = new Set();
  const once = (code, day) => { const k = `${sameEvent(code)}:${day}`; if (seen.has(k)) return false; seen.add(k); return true; };
  // After the holder stopped every key: "Stopped" once, never a "not in
  // your authorization" per day.
  const d0 = derive(S);
  const endDay = d0.state === "ended" && g && g.keys.length === 0 && g.effective_from_day != null ? g.effective_from_day : null;
  if (endDay != null) items.push({ k: "dim", ic: "stop", when: dayDate(endDay), text: "**Stopped.** You stopped validating, so from this day no key signs for your identity. Every signature already made stays in the record.", short: tr("You stopped validating"), detail: tr("From this day no key signs for your identity. Every signature already made stays in the record."), t: endDay * DAY, day: endDay });
  // The day a key signed twice: no "your signature is in it" from then on
  // (P53 §13.1: those signatures don't count).
  const voidFrom = excludedFrom(S);
  const sorted = [...recs.values()].sort((a, b) => b.day - a.day);
  const firstIn = sorted.filter((r) => ownKey(r) && ownKey(r).in_certificate && r.certificate && isFinal(r.certificate)).map((r) => r.day).sort((a, b) => a - b)[0];
  const fsig = firstSigned(S);
  // The last 30 days, one bar each, and a row for each day this key could
  // sign, newest first (rc.18: "out of order", and the same words
  // on every row). The network's days only.
  const d1 = networkFirstDay(S);
  const dx = { ctx, voidFrom, endDay, today: st.today, firstIn, fsig, d1, now: S.now ? S.now() : st.now_unix, exclUntil: (st.keys.find((k) => k.excluded_until) || {}).excluded_until ?? null };
  const stripDays = [];
  for (let d = Math.max(st.today - (HISTORY_DAYS - 1), d1 != null ? d1 : -Infinity); d <= st.today; d++) stripDays.push({ day: d, ...historyDay(S, O, recs.get(d) || null, d, dx) });
  // From the first day this key could sign: no run of stubs ahead of it.
  while (stripDays.length > 1 && (stripDays[0].kind === "pre" || stripDays[0].kind === "unknown")) stripDays.shift();
  const days = stripDays.filter((y) => DAY_ROWS.includes(y.kind));
  // The first certificate keeps its row, however long ago.
  if (firstIn != null && !days.some((y) => y.day === firstIn)) days.push({ day: firstIn, ...historyDay(S, O, recs.get(firstIn), firstIn, dx) });
  const rowDays = new Set(days.map((y) => y.day));
  // An unsafe release and the urgent update that replaces it are one
  // thing to do: the unsafe line names the release to install.
  const unsafeSaid = visibleAlerts.some((a) => a.code === "UNSAFE_RELEASE" && !a.acknowledged) && !!(updateView(S) && updateView(S).unsafe_reason);
  for (const al of visibleAlerts) {
    if (al.code === "UPDATE_URGENT" && unsafeSaid) continue;
    // Another account's key signed twice: the network's news, never one of
    // the holder's alerts ("why tell me about someone
    // else's account?"). Its own key's is KEY_EXCLUDED.
    if (al.code === "EVIDENCE") continue;
    // The country this computer couldn't find is a setting, not a day
    // (rc.18: "why is pick my country in the middle of this");
    // Settings › Privacy has its row.
    if (al.code === "LOCATION") continue;
    if (endDay != null && al.code === "NOT_GRANTED" && (al.cycle_day == null || al.cycle_day >= endDay)) continue;
    // A day's own outcome is its row: the day off, held back or another
    // result is said there, once.
    if (al.cycle_day != null && DAY_SAYS.includes(al.code) && rowDays.has(al.cycle_day)) continue;
    // An exclusion already seen is said by its days' rows, the day signed
    // twice and the days after (review, rc.18: Sun 29 Nov twice); unseen,
    // it leads the card.
    if (al.code === "KEY_EXCLUDED" && al.acknowledged && al.cycle_day != null && rowDays.has(al.cycle_day)) continue;
    if (al.cycle_day != null && !once(al.code, al.cycle_day)) continue;
    // A day before this key counted is not news (a stale
    // NOT_GRANTED offered Authorize to an authorized key).
    if (al.code === "NOT_GRANTED" && (listsKey(g, me) || (al.cycle_day != null && ctx.from != null && al.cycle_day < ctx.from))) continue;
    if ((al.code === "OFFLINE" || al.code === "WAITING_HISTORY") && al.cycle_day != null && (ctx.first == null || al.cycle_day < ctx.first || (ctx.from != null && al.cycle_day < ctx.from))) continue;
    // The horizon's line: Update, until seen (rc.25). The list's
    // deadline is quiet until a newer release is listed (dlNeeds).
    const w = isHorizonAlert(al, S) ? ["you", "down", null, "Update", "/update"]
      : (al.code === "UPDATE_DEADLINE" && !dlNeeds) ? ["dim", "down", null, null, "/update"]
      : al.code === "SIGNER_STATE" && al.level && al.level !== "AL1" ? ["dim", "info", null, null, null]
        : al.code === "CLOCK" && al.level === "AL3" ? ["you", "alert", null, null, null]
        : al.code === "CHAIN_OFF" && !alertNeeds(al) ? ["dim", "info", null, null, null]
        // rc.26: a note whose key counts now, was retired, or is listed only
        // by a wallet that left the account asks for no signature: no Sign
        // again (a tester's went back to Today with nothing to sign).
        : (al.code === "NO_TDH" || al.code === "NOT_COUNTED") && !noteOpen(S, al) ? ["dim", "info", null, null, null]
        // Tor works but no validator it knows answers through it: an
        // address added wouldn't help; the words say what will
        : al.code === "NO_PEERS" && onionsOnly(S) ? ["dim", "globe", null, null, null]
        : ALERT_WORDS[al.code] || ["dim", "info", null, null, null];
    const href = w[4] || (al.cycle_day ? `/certificate/${al.cycle_day}` : null);
    // The deadline stays on top, as the page's own line did.
    const pin = al.code === "UPDATE_DEADLINE" || ((al.code === "UPDATE_URGENT" || al.code === "UNSAFE_RELEASE") && !al.acknowledged);
    // An exclusion is dated by when it was found; its text names the day
    // signed twice (one date over two events).
    // By whom ("Reported to this Mac" by whom?): the
    // proof of a double signature reaches every validator.
    const raisedDay = Math.floor(al.raised_unix / DAY);
    // The list's deadline is dated by its day; the horizon's line, like
    // any alert, by when it was raised (its words carry the date).
    // The node updates the count on one alert and keeps its first date.
    const turns = al.code === "CHAIN_TURNS_MISSED";
    const when = turns ? tr`Alert first raised ${dayDate(raisedDay)}` : al.code === "UPDATE_DEADLINE" && dl.show && !isHorizonAlert(al, S) ? `${dl.passed ? "Since" : "Before"} ${dayDate(dueDay(S))}` : al.code === "KEY_EXCLUDED" ? dayDate(raisedDay) : al.cycle_day ? dayDate(al.cycle_day) : dayDate(raisedDay);
    // An unsafe release's row pauses signing itself (the
    // button was on another page).
    // Only where the release can sign wrong (rc.10).
    const pause = al.code === "UNSAFE_RELEASE" && !al.acknowledged && A && signsWrong(S) && !(S.status && S.status.signing_paused);
    // A day this computer was off is a line of what happened, never an
    // alert ("1 alert" over a day that is never a fault).
    const calmDay = al.code === "OFFLINE" || al.code === "WINDOW_CLOSED";
    // Red or rose, with a primary button, only where it needs the holder
    // (the node's needs_you): a row it no longer needs, or never did, is
    // grey with its link (review, slice 2b: a red Sign again under "What
    // your validator did each day.").
    const needs = alertNeeds(al) || (al.code === "UPDATE_DEADLINE" && !isHorizonAlert(al, S) && dlNeeds);
    const k = needs ? (w[0] === "bad" || w[0] === "you" ? w[0] : "you") : w[0] === "bad" || w[0] === "you" ? "dim" : w[0];
    // The holder's own change made on another computer (safety lane,
    // GRANT_CHANGED): "That was me" dismisses it here, and only here.
    // With the time it was raised: one raised again since this page read
    // it is refused, never dismissed unread.
    const mine = al.code === "GRANT_CHANGED" && !al.acknowledged && A ? { id: al.id, raised_unix: al.raised_unix } : null;
    // 0.31.7: a stopped key's link opens the Keys of its account, picked
    // in the switch, where this computer signs for two or more.
    const several = ((S.status && S.status.accounts) || []).length >= 2;
    const of = al.code === "OTHER_KEY_STOPPED" && several && (al.keys || [])[0] ? accountOf(S.status.accounts, al.keys[0].wallet) : null;
    const to = of ? of.address : null;
    const alertWords = alertText(al, S);
    const alertLine = turns && /^Your validator missed [0-9]+ of its [0-9]+ turns /.test(al.message || "")
      ? alertWords + " This count can change while the alert keeps its original date."
      : alertWords;
    items.push({ k, ic: w[1], when, turns, text: alertLine, compare: al.code === "OTHER_KEY_STOPPED", cmd: al.code === "NO_PEERS" ? noPeersCommand(S) : null, a: al.acknowledged ? null : w[3], href, pick: to, t: pin ? Infinity : al.raised_unix, day: al.code === "KEY_EXCLUDED" || al.cycle_day == null ? raisedDay : al.cycle_day, ack: al.acknowledged ? null : al.id, alert: !al.acknowledged && !calmDay, pause, mine, needs });
  }
  const from = countsFrom(S);
  // The authorization, on the day it counts from, and the first signature
  // (what happened on Sun 1 Nov?).
  // One short line in the table; the rest one tap away (review, rc.18:
  // "in authorization #1" was long and jargon).
  if (g && from != null && listsKey(g, me)) {
    const short = `Your wallet authorized key ${keyCode(me.key.pubkey)}`;
    // The key's own first signature (rc.26: the computer's first, an
    // older key's, named a replaced key's day).
    const kfirst = me.first_signed_day != null ? me.first_signed_day : fsig;
    const detail = `It signs for your identity from this day.${kfirst != null && kfirst > from ? tr` Its first signature came on ${dayDate(kfirst)}, once ${O.this} had checked the history.` : ""}`;
    items.push({ k: "ok", ic: "checkc", when: dayDate(from), text: `**${short}.** ${detail}`, short, detail, t: from * DAY, day: from });
  }
  items.sort((a, b) => b.t - a.t);
  const need = needsYou(visibleAlerts) + (dlNeeds ? 1 : 0);
  // The rows that need the holder, by the node's word (LB16: History said
  // "1 needs you" for a row the top bar didn't count).
  const open = items.filter((x) => x.needs).length;
  // Today's exception leads the page, as an alert does (a
  // held-back day under "Your days." and below the fold).
  const todayNote = ["error", "missed", "differs"].includes(d0.state);
  const alertsMode = open > 0 || todayNote;
  const R = record(S);
  const excl = (st.keys.find((k) => k.excluded_until) || {}).excluded_until ?? null;
  // The whole row is the link, with a chevron; an explicit action only
  // where something needs the holder (ten identical "See
  // the certificate" links).
  const rowOf = (x) => {
    const inner = [icon(x.ic, "g " + x.k), h("div.grow", h("span.cap", x.when), h("div", rich(x.text)), x.compare ? h("p.small", tr("Compare the same key and TDH day on both computers. A signature made there may be missing from the certificate saved here.")) : null, x.cmd ? cmdline(null, x.cmd) : null)];
    if (x.pause) return h("li", inner, h("div.btns.evbtns", pauseButton(S, A), x.a && x.href ? btn(x.a, { href: x.href, cls: "btn-sm btn-ghost" }) : null));
    if (x.mine) return h("li", inner, h("div.btns.evbtns", x.a && x.href ? btn(x.a, { href: x.href, cls: "btn-sm btn-primary" }) : null, btn("That was me", { cls: "btn-sm btn-ghost", on: () => A.control({ command: "acknowledge", ...x.mine }, "Dismissed. A later change of your identity's authorization shows here again.") })));
    const go = x.pick ? () => pick(x.pick) : undefined;
    if (x.a && x.href) return h("li", inner, btn(x.a, { href: x.href, cls: `btn-sm ${x.k === "you" || x.k === "bad" ? "btn-primary" : "btn-ghost"}`, on: go }));
    if (x.href) return h("li.evlink", h("a.evrow", { href: x.href, "data-nav": "", onclick: go }, inner, icon("arrow", "g chev")));
    return h("li", inner);
  };
  // What needs the holder, what is pinned and what is still news lead the
  // card, newest first; every other line is the day it happened on.
  const lead = (x) => x.t === Infinity || x.needs || x.alert || x.k === "you" || x.k === "bad" || !!x.mine || !!x.pause;
  const leadRows = items.filter(lead).sort((a, b) => Number(!!b.needs) - Number(!!a.needs));
  // One order, newest first: a day's result, then what else happened that
  // day (rc.18: "Sat 14, Fri 13, Thu 12, then Sun 8").
  const rows = [...days.map((y) => ({ ...y, t: y.t ?? Infinity })), ...items.filter((x) => !lead(x))].sort((a, b) => b.day - a.day || b.t - a.t);
  // A day: its date, what this computer did, what the network did; the
  // column labels say whose is which once (rc.18: "Signed, counted
  // for your account. Agreed · N accounts signed." on every row). Rows of
  // data (docs/ui-words.md).
  const dayRow = (y) => {
    if (y.kind) {
      return h("li", { "data-words": "data" }, h("a.drow", { href: y.day === firstIn ? `/card/${y.day}` : `/certificate/${y.day}`, "data-nav": "" },
        h("span.ddate", dayDate(y.day)),
        h("span.dme", h("span", { class: `dmark ${y.kind}`, "aria-hidden": "true" }), h("span", h("span.dyou", y.you), y.sub ? h("span.dsub", y.sub) : null)),
        h("span.dnet", h("span.vh", tr("Network: ")), y.net, y.two ? h("span.dsub", y.two) : null),
        icon("arrow", "g chev")));
    }
    // Anything else that happened: one short line in the table's columns,
    // the rest one tap away (review, rc.18: a four-line paragraph across
    // both columns).
    const [short, more] = eventParts(y);
    const head = [h("span.ddate", dayDate(y.day)), h("span.devt", icon(y.ic, "g " + y.k), h("span.dyou", y.turns ? tr("Alert first raised this day. ") : null, rich(short)))];
    if (!more) return h("li", y.href ? h("a.drow.evt", { href: y.href, "data-nav": "" }, head, icon("arrow", "g chev")) : h("span.drow.evt", head));
    return h("li", h("details.devfold", { "data-key": `ev:${y.day}:${short.slice(0, 32)}` }, h("summary", h("span.drow.evt", head, h("span.dfold", { "aria-hidden": "true" }))),
      h("div.devmore", h("p.small", rich(more)), y.href ? h("a.small", { href: y.href, "data-nav": "" }, placeWord(y.href), " ", icon("arrow", "gi")) : null)));
  };
  // A week in view; the older rows open in place, under it, and the
  // control stays last (rc.18). It stays as left across redraws.
  const hidden = rows.length > HISTORY_SHOWN + 1 ? rows.length - HISTORY_SHOWN : 0;
  const shownDays = hidden && !S.historyAll ? rows.slice(0, HISTORY_SHOWN) : rows;
  // The bars: one a day, oldest first, the legend with each count, the
  // same marks as the rows'.
  const tally = {};
  for (const y of stripDays) tally[y.kind] = (tally[y.kind] || 0) + 1;
  const kinds = Object.keys(DAY_MARKS).filter((k) => tally[k]);
  const hasStrip = stripDays.some((y) => DAY_ROWS.includes(y.kind));
  const dated = (k) => stripDays.filter((y) => y.kind === k).map((y) => dayDate(y.day));
  // The strip in words for a screen reader: each count, and the days of
  // the rarer marks by date.
  const stripWords = `${plural(stripDays.length, "day")}, oldest first: ${kinds.map((k) => `${k === "open" ? "today" : tally[k]} ${DAY_MARKS[k]}${k !== "counted" && k !== "open" && k !== "pre" && tally[k] <= 3 ? ` (${dated(k).join(", ")})` : ""}`).join(", ")}.`;
  const strip = hasStrip ? [
    h(`div.dstrip${stripDays.length >= STRIP_FILL ? ".full" : ""}`, h("div.dbars", { role: "img", "aria-label": stripWords }, stripDays.map((y) => h("span", { class: `dmark ${y.kind}${y.day === st.today ? " today" : ""}`, title: `${dayDate(y.day)}: ${DAY_MARKS[y.kind]}` }))),
      // Under a short strip one line, so its ends don't run together
      // (review, rc.18: "Mon 2 Nov Today").
      h("div.dticks", { "aria-hidden": "true" }, stripDays.length >= STRIP_ENDS ? [h("span", dayDate(stripDays[0].day)), h("span", tr("Today"))] : h("span", stripDays.length > 1 ? tr`Since ${dayDate(stripDays[0].day)}` : tr("Today")))),
    h("p.dlegend", kinds.map((k) => h("span", h("span", { class: `dmark ${k}`, "aria-hidden": "true" }), DAY_ROWS.includes(k) ? [h("b", String(tally[k])), " "] : null, DAY_MARKS[k]))),
    // A day off, said once (B56), not on every row.
    stripDays.some((y) => y.kind === "miss" && y.reason !== "EXCLUDED") ? h("p.cap.mt4", tr("A day not signed is never a fault.")) : null] : null;
  const happened = h("div.card", h("div.spread", h("span.label.m0", open ? { id: "needs-you", tabindex: "-1" } : {}, open ? tr("What needs you") : tr("What happened")), hasStrip && stripDays.length === HISTORY_DAYS ? h("span.cap", tr`Last ${HISTORY_DAYS} days`) : null),
    leadRows.length ? h("ul.list.events.mt12", leadRows.map(rowOf)) : null,
    strip,
    rows.length ? [h("div.dhead", { "aria-hidden": "true" }, h("span.ddate", tr("Day")), h("span.dme", O.This), h("span.dnet", tr("Network"))),
      h("ul#evdays.daylist", { "aria-label": tr`What ${O.this} and the network did, newest first` }, shownDays.map(dayRow)),
      hidden ? h("button#evmore.linkbtn.evmore", { type: "button", "aria-expanded": S.historyAll ? "true" : "false", "aria-controls": "evdays", onclick: () => { S.historyAll = !S.historyAll; if (A) A.rerender(); } }, S.historyAll ? tr("Show fewer") : tr`${hidden} more`) : null]
      : leadRows.length || hasStrip ? null : h("p.small.dim.mt12", tr("Nothing yet. Each day's result appears here.")));
  // After an exclusion the days count as counted or not (
  // a day signed twice showed as "not signed").
  // The days a key signed twice and after: signed, not counted ("11 counted" included the day signed twice).
  const voided = voidFrom != null ? month.filter((x) => x.st === "signed" && x.day >= voidFrom).length : 0;
  const counted = voidFrom != null ? month.filter((x) => x.st === "signed" && x.final && x.day < voidFrom).length : final;
  // One count of days signed, what isn't counted said inside it ("10 counted · 1 not counted · 2 not signed" was three counts).
  // The days named beside their counts, from the calendar's own data
  // (readers counted the calendar to find them).
  const named = (pick) => {
    const ds = month.filter(pick).map((x) => x.day).sort((a, b) => a - b);
    return ds.length <= 2 ? ds.map((d) => dayDate(d)).join(" and ") : `${ds.slice(0, 2).map((d) => dayDate(d)).join(", ")} and ${ds.length - 2} more`;
  };
  const missedWords = missed ? `${missed} not signed (${named((x) => x.st === "miss")})` : null;
  // The month's pictures under the list, in a fold closed until opened
  // (rc.18: one graphic above the fold, the 30-day strip); open
  // across redraws (data-key). What a picture is, said where they are.
  const calendar = h("details.card.foldcard", { "data-key": "daypics" }, h("summary", h("span.label.m0", tr("Each day's picture"))),
    h("p.cap.mt8", tr("Each signed day has a small picture of that day's result. It isn't an NFT.")),
    h("div.spread.mt16", h("span.label.m0", monthName(historyMonth(S))), h("span.cap", voided ? [tr`${counted + voided} signed (${named((x) => x.st === "signed" && x.day >= voidFrom)} not counted)`, missedWords].filter(Boolean).join(" · ") : [signed ? tr`${signed} signed${final < signed ? ` · ${final} final` : ""}` : "none signed yet", missedWords, held ? tr`${held} held back (${named((x) => x.st === "held")})` : null].filter(Boolean).join(" · "))),
    h("div.mt16", monthGrid(S, month, voidFrom)),
    // The legend where its marks are; "not yet" a plain
    // dot, apart from "not signed"; held back and not
    // counted where the month has them.
    h("p.cap.evlegend.mt16", icon("checkc", "g ok"), " signed ", icon("sparkle", "g ok"), tr(" first signature "), h("span.legdot.miss"), tr(" not signed "), held ? [h("span.legdot.held"), tr(" held back ")] : null, voided ? [h("span.legdot.void"), tr(" not counted ")] : null, h("span.legdot.ahead.dot"), tr(" not yet")),
    // Where a picture comes from, behind its How? (the
    // lede's "drawn from the day's result code" was jargon).
    // Both folds on one line (14 Nov).
    h("div.howrow.mt8", signed ? howBox(tr("Each picture is drawn from the day's result, so everyone who signed the same result sees the same picture."), "certificate", "final", tr("Where the pictures come from")) : null,
      pastDaysHow(S)));
  // The list first, its strip the page's graphic; the pictures under it
  // (rc.18). Something to know leads the list's card.
  const left = [happened, h("div.mt20", calendar)];
  // The headline counts what it lists ("One thing to
  // know." over two alerts); no milestones (B56).
  const nAlerts = items.filter((x) => x.alert).length;
  // "Nothing needs you yet" while the deadline waits for a release.
  // "yet" was ominous; the deadline is said as the one
  // thing, with its day, and a day off is no alert.
  // Final copy pass: no count of alerts over "Nothing needs you" ("1
  // alert. Nothing needs you." over a held-back day read as trouble).
  const dlWaits = dl.show && !dlNeeds;
  const head = !alertsMode ? tr("What your validator did each day.") : open ? `${plural(Math.max(nAlerts, open), "alert")}. ${open} ${open === 1 ? "needs" : "need"} you.` : nAlerts && dlWaits ? `${plural(nAlerts, "alert")}. One needs you before ${dayDate(dueDay(S))}.` : tr("Nothing needs you.");
  // Under "Nothing needs you", the day that isn't signed, said calmly
  // (the headline sat over a missed day).
  const calm = alertsMode && !open ? (d0.state === "missed" ? `${O.This} didn't sign ${dayDate(st.today)}. That is never a fault.` : d0.state === "error" ? `${O.This} held back ${dayDate(st.today)}. It tries again tomorrow by itself.` : d0.state === "differs" ? `${O.This} signed a result that differs from the agreed one. That isn't a fault.` : null) : null;
  // One plain line on the pictures; nothing about minting (saying "nothing is minted" planted the idea).
  const main = mainOf(page([h("span.label", tr("History")), dayTag(S, st.today)], head,
      // "result code" was jargon, and readers asked whether
      // the pictures were NFTs they got; the same picture for the same result
      // is the calendar's How?.
      // The pictures' line is in their fold (rc.18).
      alertsMode ? calm : null,
      // what this computer's wallets did on the 6529 chain, beside what the
      // validator did (Transactions' list, txhistory.js HISTORY_PATH)
      h("p.cap.mt8", tr("What your wallets and your identity sent and signed on the 6529 chain is in "), h("a", { href: "/transactions/history", "data-nav": "" }, tr("All your transactions")), ".")),
    h("section.split", h("div", left),
    h("aside.sticky", h("div.card", h("span.label", tr("Your record")), h("dl.kv.stack",
        // The network's first day, pinned.
        signedDayOne(S) ? [h("dt", tr("The network's first day")), h("dd", tr("Signed"))] : null,
        // With the days signed and not final yet, so it agrees with Today's
        // count of days signed.
        h("dt", tr("Certificates with your signature")), h("dd", certsWords(S, R, { dd: true })),
        // What the date is the first of ("First" under a
        // count of 0 certificates).
        h("dt", tr("First signature")), h("dd", firstSigned(S) != null ? dayDate(firstSigned(S)) : tr("not yet")),

        held ? [h("dt", tr("Days held back")), h("dd", String(held))] : null,
        excl ? [h("dt", tr("Exclusions")), h("dd", `1, until ${dayDate(excl)}`)] : null)),
      // 0.1.0 has no tray, so no notification is promised;
      // one way back, in this system's words ("bookmark it"
      // led to a page that could only look).
      // What to do, and how often (readers feared
      // missing the update deadline or a "Needs you").
      // One thing per row, a missed week said to cost nothing, the release
      // said as 6529's to publish (readers feared missing
      // something, and "install the next release" before one was out).
      // Lean (docs/ui-words.md): a closed fold, led by
      // the reassurance ("I'll forget, and a real problem could sit
      // unseen").
      h("details.card.mt16.foldcard", { "data-key": "alertsfold" }, h("summary", h("span.label.m0", tr("How alerts reach you"))), h("ul.list.tight.mt12",
        // Nothing is lost by not looking, and how a need shows ("I'll forget, and nothing will tell me").
        // "I'll forget to look, and miss the one thing
        // that matters". Final copy pass: the fact first, and no "nothing is
        // lost" (a release listed unsafe or a blocked Tor can wait unseen,
        // and a week without a signature stops the account counting).
        h("li", icon("info", "g dim"), h("span", tr("This release sends no notifications, so look here or at Today about once a week. A day it doesn't sign is never a fault. When something needs you, every page's top bar says “Needs you” in red."))),
        // B56's words for a day off, and what a week without a
        // signature does, as Leave says it.
        h("li", icon("info", "g dim"), h("span", tr`${WEEK_OFF} A missed or held-back day needs nothing from you.`)),
        h("li", icon("info", "g dim"), h("span", `${startsAgain(S, O)}To see this page again, ${reopenWords(O)}`)))))));
  return { top: { on: "history", alerts: need, status: need ? "need" : undefined }, main, tab: "history", title: tr("History") };
}

// ---------------------------------------------------------------- Settings
// Peers where this server keeps no list for peers.js's card (an older node,
// a page without the node's reads): how many, this node's peer ID and
// addresses with Copy, and at 0 peers what to do. "Add a peer" writes
// p2p.bootstrap through Configure if the node offers the field ("bootstrap"
// in SetupView.configurable); otherwise it says how in config.toml.
function peersFallback(S, A, O, can) {
  const st = S.status;
  const id = st.net.peer_id || null;
  const lines = bootstrapLines(st);
  const copy = (text, what) => h("button.copy", { type: "button", "aria-label": tr`Copy ${what}`, onclick: async (e) => { const b = e.currentTarget; const ok = await copyText(text); b.lastChild.textContent = ok ? tr("Copied") : tr("Select and copy"); } }, icon("copy", ""), h("span", tr("Copy")));
  const cfg = (S.setup && S.setup.settings) || {};
  const have = Array.isArray(cfg.bootstrap) ? cfg.bootstrap : [];
  const editable = can("bootstrap");
  const box = S.peerEdit ? (() => {
    const ta = h("textarea.input", { rows: 3, spellcheck: "false", "aria-label": tr("Peer addresses, one per line"), placeholder: "/onion3/…:4001/p2p/12D3KooW…  or  /ip4/192.0.2.10/tcp/4001/p2p/12D3KooW…" });
    ta.value = have.join("\n");
    // Only a validator with an address can send one (a
    // blocker): at home that is one with Help new validators find the
    // network on (peers.js selfBlock: otherwise it only connects out).
    return h("div.pastebox", h("p.small", tr("A holder you know whose validator has Help new validators find the network on can send you its address. Put one address on each line.")), ta,
      h("div.btns.mt12", btn("Save peers", { cls: "btn-sm btn-primary", on: async () => { const r = await A.control({ command: "configure", bootstrap: ta.value.split(/\n+/).map((x) => x.trim()).filter(Boolean) }, null); if (r) S.peerEdit = false; A.rerender(); } }),
        h("button.btn.btn-sm.btn-quiet", { type: "button", onclick: () => { S.peerEdit = false; A.rerender(); } }, tr("Cancel"))));
  })() : null;
  const none = st.net.peers === 0;
  return h("div.card.mt20", { id: "peers" }, h("span.label", tr("Peers")),
    h("div.setrow", h("div", h("b", tr("Other validators")), h("span", none ? tr`None found yet. ${O.This} needs one to send its signature and to fetch the history.` : tr`Connected to ${plural(st.net.peers, "other validator")}.`)),
      h("div.val", none ? h("span.mark", icon("ring", "g dim"), tr("None yet")) : h("span.mark.ok", icon("check"), String(st.net.peers)))),
    h("div.setrow", h("div", h("b", tr("Add a peer")), h("span", editable ? (have.length ? tr`${plural(have.length, "address", "addresses")} added by hand.` : tr("Validators usually find each other, so you rarely need this. If the count stays at none for more than 10 minutes, add one."))
      : tr`Validators usually find each other, so you rarely need this. If the count stays at none for more than 10 minutes, add a validator's address under ${"p2p.bootstrap"} in ${"config.toml"} and restart the validator service.`)),
      h("div.val", editable && !S.peerEdit ? h("button.small.copy", { type: "button", onclick: () => { S.peerEdit = true; A.rerender(); } }, tr("Add a peer")) : editable ? null : h("span.cap", tr`In ${"config.toml"}`))),
    box,
    id ? h("div.setrow.wide", h("div", h("b", tr("This validator's peer ID")), h("span", tr("What other validators need to reach it.")), h("code.peerid", id)), h("div.val", copy(id, "the peer ID"))) : null,
    lines.length ? h("div.setrow.wide", h("div", h("b", tr("This validator's address")), h("span", tr("Send it to someone whose validator should connect to this one. It lists only public or onion addresses and leaves out a home address.")), lines.map((l) => h("code.peerid", l))), h("div.val", copy(lines.join("\n"), "this validator's address"))) : null);
}

// The one line of belonging in Settings › About: whose
// validator, since when, and what the record holds.
function belonging(S) {
  const st = S.status;
  const g = latestGrant(S);
  const R = record(S);
  const from = countsFrom(S);
  if (!g || from == null) return null;
  // "Signing since" the first signature; before it, authorized from
  // the day it counts ("since Mon 19 Oct" on a node that
  // first signed on Wed 21 Oct).
  const first = firstSigned(S);
  // One line (it wrapped and orphaned "in the record").
  // Day one is said by the record (the line wrapped and
  // ended on a separator).
  const sinceOne = first != null && first === networkFirstDay(S);
  // "Signing", the word every other page uses.
  // No count of certificates on a page of settings (
  // docs/ui-words.md's own example has none).
  const bits = [first != null ? `Signing for ${short(g.account)} since ${sinceOne ? "day one" : dayDate(first)}` : `Authorized for ${short(g.account)} from ${dayDate(from)}`, first != null && !sinceOne && signedDayOne(S) ? "signed day one" : null].filter(Boolean);
  return bits.join(" · ");
}

// "0.1.0-rc.5, a test version": a release in words (
// "the fifth test version of 0.1.0" was a mouthful, and "is a test
// version safe on the real network?").
// "rc.5" meant nothing, and "a test version" read as a
// fake network.
export function versionWords(v) {
  return testRelease(v) ? tr`Test version ${v}` : String(v || "");
}
// Every release below 1.0 is a test release (D137): the 0.1.0-rc.N up to
// rc.26, and the plain numbers from 0.27.0 (rc.27) on. So is a release
// candidate of any version, 1.0.0-rc.1 too (releases' Version::is_test).
function testRelease(v) {
  return /^(0\.\d+\.\d+(-rc\.\d+)?|\d+\.\d+\.\d+-rc\.\d+)$/.test(String(v || ""));
}
// What running a test version means, under its name, said once on This
// computer ("a test on the real network?" beside the
// developers' test network; the disclaimer on every page).
// "a test version, the main network and a test network,
// three things": the row says "a test release on the main network", this
// the one fact under it.
// A test release on the main network; what is a test is the chain's
// currency (14 Nov: "Nothing uses its results yet" stopped being
// true once the chain weighed its votes by the daily TDH).
export const TESTING_WORDS = null;

// "0.1.0-rc.5": which test release it is, said once.
export function rcWords(v) {
  const m = /^(\d+\.\d+\.\d+)-rc\.(\d+)$/.exec(String(v || ""));
  if (!m) return null;
  const n = Number(m[2]);
  const nth = ["first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth", "tenth"][n - 1] || `${n}th`;
  return tr`rc.${n} means the ${nth} test version of ${m[1]}.`;
}

// Light, dark or the device's own, kept in this browser (
// a switch whose off meant two things).
// The theme, kept by the validator for a signed-in page (node-ui
// memory.rs, B147: the app's window forgot dark mode when it closed), and
// in this browser too, for the first paint.
function themeChoice(S, A) {
  const cur = store("validator.theme") || "device";
  const set = (v) => {
    store("validator.theme", v === "device" ? null : v);
    const light = v === "device" ? !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) : v === "light";
    document.documentElement.setAttribute("data-theme", light ? "light" : "dark");
    if (S.session && S.session.admin) {
      S.session.theme = v === "device" ? null : v;
      postJson("/api/v1/ui", { theme: v }).catch(() => {});
    }
    A.rerender();
  };
  // One control of three parts, the full width on a phone (rc.18:
  // three stacked buttons at 390 px).
  return h("div.seg.themechoice", { role: "group", "aria-label": tr("Theme") },
    [["light", tr("Light")], ["dark", tr("Dark")], ["device", tr("This device")]].map(([v, t]) => h("button.segbtn", { type: "button", "aria-pressed": cur === v ? "true" : "false", "aria-label": v === "device" ? tr("Same as this device") : null, onclick: () => set(v) }, t)));
}

// Why this computer has no country (LocationView.not_found), in one line,
// or null while it looks or once it has one (rc.5, at home with Tor
// on: "no IP address db yet?"; 14 Nov: "This computer couldn't work
// it out by itself: with Tor on, it asks no outside service."). The list
// ships with the release; at home with Tor on the validator asks only this
// computer's network and the router for the address (labels.rs
// discovery), and a router with UPnP and NAT-PMP off, as many are, gives
// none.
export function notFoundWords(L, st, O) {
  switch (L && L.notFound) {
    case "NO_ADDRESS": return st.tor.enabled ? tr`${O.This} couldn't work it out by itself. With Tor on, it asks no outside service.`
      : tr`${O.This} couldn't work it out by itself, and asking outside services is off.`;
    case "NO_ADDRESS_OUTSIDE": return tr`${O.This} couldn't find its internet address, even through outside services.`;
    case "NOT_IN_DATA": return tr`The country list has no country for ${O.this}'s internet address.`;
    case "NO_IP_DATA": return tr("This version of the validator has no country list.");
    default: return null;
  }
}

// The switch for `[location] outside_lookup`, by what the holder gets.
export const OUTSIDE_TITLE = "Let it find my country";

// What daily reports say about where this computer is, as Settings shows
// it: the continent and the kind of place while Show my location is on,
// the country while Show my country is on (labels.rs published_continent,
// published_infrastructure, country). A data center's provider is never in
// a report (messages.rs has no field for it), so it isn't here.
export function reportPlace({ continent, kind, country, tier1, dc }) {
  if ((dc || country === "Space") && country) return [country, ...(tier1 ? [kind] : [])].join(" · ");
  const parts = tier1 ? (continent ? [continent, kind] : [`${kind.charAt(0).toUpperCase()}${kind.slice(1)}`, "no continent"]) : [];
  if (country) parts.push(country);
  return parts.length ? parts.join(" · ") : "No location";
}
// The row's words for Show my location, by what goes in (14 Nov:
// say exactly what is shared when it's on, and that nothing is when it's
// off): the continent and the kind of place. Without a country there is
// no continent yet (code review, rc.18: the line promised one beside "Home
// · no continent"). The country is Show my country's to say. Any kind of
// place (home, office, data center, off grid, at sea), said by example.
export function locationWords(on, { continent, country }, O) {
  if (on) return continent ? tr("Daily reports say your continent and the kind of place, such as home or data center.")
    : tr("Daily reports say the kind of place, and your continent once your country is set.");
  return country ? tr("Daily reports say only your country, because Show my country is on.") : tr`Daily reports say nothing about where ${O.this} is.`;
}
// The Ethereum server's sentence (2026-11-02; node-compute
// source.rs: the server whose answers passed the most checks, or the own
// node's clients and versions when its cross-check passes).
export const alsoInReports = () => tr("The Ethereum server used most, or your own node's software and version.");
// A change the running validator takes at its next start (a node that
// can't apply [location] at once): said once, next to the value, in
// Settings' one phrase for it.
export const NEXT_START = "from the next start";

// Settings › Privacy › Your location: one group, in this order (14
// Nov: "more coherent but still poorly written"). Show my location and
// what it shares; your country, and why it isn't set while it isn't; the
// outside lookup where it can help; Show my country once there is one;
// what daily reports show now; what else they carry. No How?: each row
// says it in one line, and the card's foot says the reports are public.
// The node applies [location] at once (api.rs Configure), so nothing here
// says "next start"; a node that can't still gets one plain line.
// `row`, `sw` and `can` are Settings' own.
export function locationRows(S, A, O, { row, sw, can, act }) {
  const st = S.status, su = S.setup;
  const L = publicLabel(st);
  const cfg = (su && su.settings) || {};
  // An older node says nothing of its label: no label row, never a guess.
  if (!L) return [row(tr("Show my country"), tr("Off by default. If you show your country, anyone can see which country your identity signs from."), sw("publish_country", !!cfg.publish_country, "Show my country"))];
  const saved = (su && su.settings_saved) || null;
  const pend = S.cfgPending || (S.cfgPending = {});
  const busy = S.cfgBusy || (S.cfgBusy = {});
  const has = (o, k) => !!o && Object.prototype.hasOwnProperty.call(o, k);
  // What config.toml holds for the next start, and what a switch shows:
  // that, or a change on its way to the node.
  const later = (k, now) => (has(pend, k) ? pend[k] : saved && saved[k] != null ? saved[k] : now);
  const shown = (k, now) => (has(busy, k) ? busy[k] : later(k, now));
  // A page that can only look isn't sent the country (D126, routes.rs
  // redact_settings): it says nothing of a change it can't see.
  const known = !(S.session && S.session.mode === "node" && !S.session.admin);
  // The country config.toml holds, when it differs from what runs (a node
  // that takes it at its next start, or one edited by hand).
  const running = cfg.country || null;
  const savedCountry = has(pend, "country") ? pend.country : saved && has(saved, "country") ? saved.country || null : running;
  const changed = known && (savedCountry || null) !== running;
  const next = changed ? (savedCountry ? countryOf(savedCountry) : null) : L.country;
  const showOn = !!shown("publish_country", cfg.publish_country);
  const locOn = !!shown("publish_continent", cfg.publish_continent !== false);
  const countryOn = showOn && !!next;
  const locLater = !!later("publish_continent", cfg.publish_continent !== false);
  const countryLater = !!later("publish_country", cfg.publish_country) && !!next;
  const editable = can("country");
  // Show my country saved on with no country (rc.3's state): a
  // pick keeps it off.
  const stray = !next && showOn;
  const open = () => { S.countryEdit = true; S.countryStray = stray; A.rerender(); };
  const rows = [];

  // 1. Show my location: `[location] publish_continent` (D159), on by
  // default. Off, nothing goes in: Show my country goes off with it.
  // Marked for the next start only once the node says it waits (code
  // review, rc.18: the mark flashed on a change in effect at once).
  const locSwitch = switchEl(locOn, async (v) => {
    const cmd = { command: "configure", publish_continent: v };
    if (!v && showOn && can("publish_country")) cmd.publish_country = false;
    busy.publish_continent = v;
    if (cmd.publish_country === false) busy.publish_country = false;
    A.rerender();
    const r = await A.control(cmd, null);
    delete busy.publish_continent;
    delete busy.publish_country;
    if (r && r.restart) {
      pend.publish_continent = v;
      if (cmd.publish_country === false) pend.publish_country = false;
    } else if (r) { delete pend.publish_continent; delete pend.publish_country; }
    A.rerender();
  }, !can("publish_continent"), tr("Show my location"));
  rows.push(row(tr("Show my location"), locOn && next?.code === "SPACE" ? tr("Reports share the kind of place without a continent.") : locationWords(locOn, { continent: !!next || !!L.continent, country: countryOn }, O), locSwitch, "locrow"));

  // 2. Your country: what the continent is read from. Why it isn't set,
  // only while it isn't.
  const why = known && !next ? notFoundWords(L, st, O) : null;
  const countryVal = !known && L.continent ? h("span.valnow", tr("Hidden on this page"))
    : [h(next ? "span.valnow" : "span.valnow.dim", next ? next.name : tr("Not set")),
      editable && !S.countryEdit ? act(next ? tr("Change") : tr("Pick your country"), open) : editable ? null : h("span.cap", tr("Not in this version"))];
  rows.push(row(tr("Your country"), next?.code === "SPACE" ? tr("Only for a validator running in space. On Earth, use your country even with satellite internet.") : why, countryVal, "countryrow"));
  if (S.countryEdit && editable) rows.push(countryPicker(S, A, O, { pend, current: next }));

  // The outside lookup only where its address is no secret: Tor off, as
  // in a data center, a switch already on, or no address found (every reader was scared it was there at all; at home, picking
  // the country does the same job privately). It takes effect at the next
  // start, when the country is looked up.
  const on = !!cfg.outside_lookup;
  const noAddress = known && !next && L.notFound === "NO_ADDRESS";
  if (can("outside_lookup") && (on || !st.tor.enabled || noAddress)) {
    // What it gives away, said the same with the switch on or off
    // (rc.18: "Leave this off unless…" beside a switch that was on).
    rows.push(row(OUTSIDE_TITLE, tr`${on ? "Outside" : "When on, outside"} services see ${O.this}'s internet address if it can't find it by itself.`,
      sw("outside_lookup", on, OUTSIDE_TITLE)));
  }

  // 3. Show my country, once there is one: off at home by default, on in
  // a data center, whose address is public (D159). Shown while Show my
  // location is on, or while it is on by itself.
  if ((next || (!known && L.continent)) && (locOn || countryOn)) {
    const words = !known ? tr("When on, daily reports name your country too.")
      : next.code === "SPACE" ? tr("Turn this on to include Space in daily reports.")
      : L.dc ? (showOn ? tr("On by default here, since a data center's address is public.") : tr`When on, daily reports name ${next.name} too, as a data center's do by default.`)
        : tr`When on, daily reports name ${next.name} too.`;
    rows.push(row(tr("Show my country"), words, sw("publish_country", !!cfg.publish_country, "Show my country")));
  }

  // 4. What daily reports show now, and what they show once a change the
  // running validator hasn't taken yet applies.
  const nowWords = reportPlace({ continent: L.continent, kind: L.kind, country: L.shown && L.country ? L.country.name : null, tier1: L.tier1, dc: L.dc });
  const nextCont = next ? CONTINENT_NAME[next.continent] : null;
  const afterWords = reportPlace({ continent: changed ? nextCont : L.continent, kind: L.kind, country: countryLater ? next.name : null, tier1: locLater, dc: L.dc });
  const waits = known && afterWords !== nowWords;
  // Why "data center" ("Hetzner?"): the company that
  // owns the address, which no report names (D159).
  const dcWhy = L.dc && L.tier1 ? `${L.provider ? `${L.provider}, a hosting company,` : "A hosting company"} owns ${O.this}'s address, so it counts as a data center.` : null;
  rows.push(row(tr("Daily reports show now"), waits ? `${afterWords} ${NEXT_START}.` : dcWhy, h("span.valnow", nowWords), "nowrow"));
  // 5. What else every report carries.
  rows.push(row(tr("Also in daily reports"), alsoInReports(), null, "alsorow"));
  return rows;
}

// The country picker (Settings › Privacy): a search over the ISO list and
// the choice written to config.toml's [location] country. No example
// country and no guess from the time zone (rc.5: "don't make Greece
// the guess"; the zone said Asia for Athens, as in B2).
function countryPicker(S, A, O, { pend, current }) {
  const input = h("input#countryq.input", { type: "search", autocomplete: "off", spellcheck: "false", "aria-label": tr("Search for your country"), placeholder: tr("Type a country or Space") });
  input.value = S.countryQ || "";
  const list = h("ul.list.tight.picklist.mt12", { id: "countrylist", "aria-label": tr("Countries"), "aria-live": "polite" });
  const close = () => { S.countryEdit = false; S.countryStray = false; S.countryQ = ""; A.rerender(); };
  const write = async (code) => {
    const cmd = { command: "configure", country: code };
    // Shown off while there was no country: picked, it stays off.
    if (code === "SPACE" || (code && S.countryStray)) cmd.publish_country = false;
    const r = await A.control(cmd, null);
    if (!r) { close(); return; }
    // Taken at once (api.rs Configure): nothing waits. A node that takes
    // it at its next start: marked so until then.
    if (r.restart) {
      pend.country = code || null;
      if (cmd.publish_country != null) pend.publish_country = cmd.publish_country;
    } else { delete pend.country; if (cmd.publish_country != null) delete pend.publish_country; }
    // What the reports show, in one message ("Saved"
    // beside "home (no continent yet)" and "Greece from the next start"
    // read as three states): now, from the node's refreshed label, or once
    // the validator restarts.
    const L = publicLabel(S.status);
    if (L) {
      const c = code ? countryOf(code) : null;
      const showing = cmd.publish_country != null ? cmd.publish_country : !!((S.setup && S.setup.settings) || {}).publish_country;
      S.flashMsg = [false, r.restart
        ? `Saved. Daily reports show ${reportPlace({ continent: c ? CONTINENT_NAME[c.continent] : null, kind: L.kind, country: showing && c ? c.name : null, tier1: L.tier1, dc: L.dc })} ${NEXT_START}.`
        : `Saved. Daily reports now show ${reportPlace({ continent: L.continent, kind: L.kind, country: L.shown && L.country ? L.country.name : null, tier1: L.tier1, dc: L.dc })}.`];
    }
    close();
  };
  // The whole row is the button: one tap on a phone, no column of buttons.
  const item = (c) => h("li", h("button.pick", { type: "button", "aria-label": tr`Choose ${c.name}`, onclick: () => write(c.code) },
    icon("globe", "g dim"), h("span.pickwho", h("b", c.name), h("span.cap", c.code === "SPACE" ? tr("Only if the validator itself is in space") : `${CONTINENT_NAME[c.continent]} · ${c.code}`)), h("span.pickgo", tr("Choose"))));
  const fill = () => {
    S.countryQ = input.value;
    clear(list);
    const found = findCountries(input.value);
    found.forEach((c) => list.appendChild(item(c)));
    if (input.value.trim() && !found.length) list.appendChild(h("li.cap", tr("No country by that name. Try its two-letter code.")));
  };
  input.addEventListener("input", fill);
  fill();
  setTimeout(() => { if (input.focus) input.focus(); }, 0);
  return h("div.pastebox", { id: "countrypicker" },
    h("div.mt12", input), list,
    h("div.btns.mt12",
      current && (S.setup.settings || {}).country ? btn(tr("Remove my country"), { cls: "btn-sm btn-ghost", on: () => write("") }) : null,
      h("button.btn.btn-sm.btn-quiet", { type: "button", onclick: close }, tr("Cancel"))));
}

// Settings › Ethereum: the servers in use, each with its live state
// (rc.3: "Automatic: 4 public servers" over an empty box). The list is the
// node's (SetupView settings.server_list), so it shows whatever the
// release's defaults are; the state is the data source's.
// Each server's job in words ("Final blocks" and "Older
// data" meant nothing).
const ROLE_WORDS = { execution: "Ethereum data", beacon: "Confirms blocks", archive: "Older Ethereum data", logs: "Used only by a validator that doesn't check the history", "own-execution": "Your node, for Ethereum data", "own-beacon": "Your node, to confirm blocks" };
// The servers by their own names ("publicnode",
// "mevblocker"); a name not here shows as the list has it.
const SERVER_NAMES = { publicnode: "PublicNode", "publicnode-beacon": "PublicNode", mevblocker: "MEV Blocker", bloxroute: "bloXroute", "0xrpc": "0xRPC", "stakely-beacon": "Stakely", lodestar: "Lodestar", blast: "Blast", flashbots: "Flashbots", drpc: "dRPC", "6529": "6529", "6529-beacon": "6529" };
export function serverRows(S) {
  const st = S.status, su = S.setup;
  const cfg = (su && su.settings) || {};
  const entries = [...(cfg.own_node ? [{ name: "Your node", role: "own-execution", url: cfg.own_node }] : []),
    ...(cfg.own_node && cfg.own_node_beacon ? [{ name: "Your node's beacon API", role: "own-beacon", url: cfg.own_node_beacon }] : []),
    ...(cfg.server_list || [])];
  if (!entries.length) return null;
  const host = (u) => { try { return new URL(u).host; } catch (_) { return String(u); } };
  const unchecked = cfg.history_mode === "unchecked";
  // Rows used only by a validator that doesn't check the history, shown
  // only there ("skips the history check" read as unsafe).
  if (!unchecked) entries.splice(0, entries.length, ...entries.filter((x) => x.role !== "logs"));
  // Before Tor is ready nothing is asked, and the page says why ("Not asked yet" nine times read as broken).
  // Never while this network goes without Tor: then servers are asked
  // directly (LB1).
  const torWait = torIsTheWay(st) && !torCarries(st);
  const stateOf = (e) => {
    const live = st.data.servers.find((x) => x.name === e.name && x.role === e.role) || (e.role.startsWith("own-") ? st.data.servers.find((x) => x.role === e.role) : null);
    return live ? live.state || (live.healthy ? "OK" : "FAILING") : "NOT_ASKED";
  };
  const mark = (e) => {
    if (e.role === "logs" && !unchecked) return h("span.mark", icon("ring", "g dim"), tr("Not used"));
    const live = st.data.servers.find((x) => x.name === e.name && x.role === e.role) || (e.role.startsWith("own-") ? st.data.servers.find((x) => x.role === e.role) : null);
    const why = live && live.last_error ? { title: live.last_error } : {};
    return {
      OK: h("span.mark.ok", why, icon("check"), tr("Answering")),
      SLOW: h("span.mark", why, icon("info", "g dim"), tr("Slow")),
      FAILING: h("span.mark", why, icon("alert", "g bad"), tr("Failing")),
      TOR_REFUSED: h("span.mark", why, icon("alert", "g bad"), tr("Refuses Tor")),
    }[stateOf(e)] || h("span.mark", icon("ring", "g dim"), torWait ? tr("Waiting for Tor") : tr("Not asked yet"));
  };
  const list = h("ul.list.tight.peerlist.srvlist.mt12", { "aria-label": tr("Ethereum servers in use") },
    entries.map((e) => h("li.peerrow", icon("eth", "g dim"),
      h("div.peerwho", h("b", SERVER_NAMES[e.name] || e.name), h("span.srvline", `${ROLE_WORDS[e.role] || e.role} · `, h("span.mono", host(e.url)))),
      h("div.peeract", mark(e)))));
  // The public services counted in one line with their state, the Servers
  // row's status line, which opens the list (14 Nov: "11 public
  // servers · 9 OK so far" floated as an orphan blue line). Answering is
  // OK: asked, and its recent answers passed the checks; the rest by what
  // the node says of them, so none reads as down before it was asked.
  const pub = entries.filter((e) => !e.role.startsWith("own-") && !(e.role === "logs" && !unchecked));
  const states = pub.map(stateOf);
  const ok = states.filter((x) => x === "OK").length;
  const bad = states.filter((x) => x === "FAILING" || x === "TOR_REFUSED").length;
  const slow = states.filter((x) => x === "SLOW").length;
  const asked = states.filter((x) => x !== "NOT_ASKED").length;
  const parts = !asked ? [torWait ? "waiting for Tor" : "not asked yet"]
    : [ok ? (ok === pub.length ? "all answering" : tr`${ok} answering`) : null, slow ? tr`${slow} slow` : null, bad ? tr`${bad} failing` : null, asked < pub.length ? tr`${pub.length - asked} not asked yet` : null].filter(Boolean);
  const chosen = !!(cfg.servers && cfg.servers.length);
  const summary = !pub.length ? tr("Your own node") : `${plural(pub.length, chosen ? "server" : "public server")} · ${parts.join(", ")}`;
  // Their names are their own, said above the list (
  // "MEV Blocker" sounded like a trading bot or a hacking tool).
  // Through Tor only where Tor is the way out here (never without Tor on
  // this network).
  const torEth = torIsTheWay(st) && st.tor.ethereum !== false;
  // The summary counts every public role. An archive or beacon reply
  // tells us nothing about requests for current execution data.
  const current = entries.filter((e) => e.role === "execution" || e.role === "own-execution");
  const failed = current.length > 0 && current.every((e) => ["FAILING", "TOR_REFUSED"].includes(stateOf(e)));
  return { summary, bad: bad > 0,
    list: h("div.srvopen", { id: "serverlist" },
      failed ? h("p.small", "Every server for current Ethereum data failed its last check. Block confirmations and older data have separate checks.") : null,
      // What they are, once ("MEV Blocker" read as a
      // trading bot; "the services' own names" told no one anything).
      // 6529's own node is one of them, through its gateway (D154).
      h("p.small", tr`These are public Ethereum servers anyone can use. ${machine(S).This} only reads from them${torEth ? ", through Tor," : ""} and sends no transactions.${pub.some((e) => e.name.startsWith("6529")) ? " 6529's own Ethereum node is among them, named 6529." : ""}`), list) };
}

// The Servers row's line (14 Nov), by how requests are sent, in
// one line (rc.18: the status and two more lines): each request
// for blocks goes to one healthy server drawn at random (D154, node-compute
// source.rs), after the own node while it answers; every finality server
// is asked for each finality update, so "for blocks"; every answer is
// checked either way.
export function serverWords(S) {
  const cfg = (S.setup && S.setup.settings) || {};
  if (cfg.servers && cfg.servers.length) return tr`You chose ${plural(cfg.servers.length, "server")}: ${cfg.servers.map((x) => x.split("=")[0]).join(", ")}. Every answer is checked.`;
  if (cfg.own_node) return tr("Your own node answers first, then these, and every answer is checked.");
  return tr("Each request for blocks goes to one at random, and every answer is checked.");
}

// Ethereum's state in one row sentence (docs/ui-words.md): how fresh the
// newest block it checked is, never its number ("a
// number that means nothing"); a step under way in views.js's own words.
export function ethLine(S, e) {
  const age = blockAge(S.status, S.now ? S.now() : S.status.now_unix);
  // Checks failing in a row: the node's words (DataView.failing).
  if (e.state === "done" && !(S.status.data.failing && S.status.data.failing.words)) return age != null ? tr`Checked up to ${agoWords(age)} ago.` : tr("Up to date.");
  return e.lean || e.detail;
}

// Settings › About: the release check's switch (`[update] check`), in
// effect at once (Configure answers restart: false, so no "after a
// restart"). Its state is the node's (StatusSnapshot.update.check); a
// build without the check has no row.
function updateRow(S, A, can) {
  const st = S.status;
  const u = updateView(S);
  if (!u) return null;
  const shown = S.updCheckPending != null ? S.updCheckPending : !!u.check;
  // Word for word; without Tor's fetches at home, no Tor in them.
  const tor = st.mode === "rack" || (torIsTheWay(st) && st.tor.fetches !== false);
  return h("div.setrow.updrow", { id: "update-check" },
    // Update's words for a list another validator passes on ("strangers passing releases sounds risky").
    // The fixed sentence in the row, the rest behind its How?
    // (41 words in a row).
    h("div", h("b", tr("Check for new releases")), h("span", tr`Asks ${"6529.io"} for 6529's signed list of releases once an hour${tor ? ", through Tor at home" : ""}.`)),
    h("div.val", switchEl(shown, async (v) => {
      S.updCheckPending = v;
      await A.control({ command: "configure", update_check: v }, v ? tr`The validator now asks ${"6529.io"} for new releases.` : tr`The validator no longer asks ${"6529.io"}. The release list can still reach it from other validators.`);
      S.updCheckPending = null;
      A.rerender();
    }, !can("update_check"), tr("Check for new releases"))));
}
// "Install updates automatically" (`[update] auto`; the automatic
// updates plan): the row's words with the switch on and off, and the line
// under it while the check is off, since then nothing is fetched and so
// nothing installs.
export const AUTO_ON_WORDS = "When 6529 releases an update, this validator installs it by itself, after the day's vote, and goes back to this release if the new one doesn't start.";
export const AUTO_OFF_WORDS = "You install each update yourself, from the Update page.";
export const AUTO_NEEDS_CHECK = "Updates can't install by themselves while Check for new releases is off.";
// The node's words, kept in views.js (tools/auto14.test.mjs holds them to
// the Rust).
export { VOTE_WAIT, RESTART_WAIT, NO_UPDATER };
// Under Cancel and Remove the download while the release installs by
// itself.
// No time: an hour or two later, or, after Update now pressed early, the
// release's own random time within 30 minutes of the list; either one
// moved past the hold around the vote.
export const AUTO_AGAIN = "Automatic updates download it again by themselves later. To stop that, turn them off in Settings.";

// After an automatic install, the updater checks the release through its
// first day's vote (UpdateView.auto.vote_check): its words, before the time
// (service_sm::auto::VOTE_CHECK, which auto14.test.mjs holds them to).
export const VOTE_CHECK = "This validator checks it through its first day's vote, about ";
// That line, the time in the holder's zone, as every time on the page.
export const voteCheckWords = (c, now) => tr`${c.version} is installed. ${VOTE_CHECK}${hereFrom(c.at_unix, now)}.`;
// A newer release downloaded meanwhile waits for that check
// (service_sm::auto::INSTALL_WAIT), in the holder's time.
export const INSTALL_WAIT = "It installs once this validator has checked ";
export const installWaitWords = (c, now) => `${INSTALL_WAIT}${c.version} through its first day's vote, about ${hereFrom(c.at_unix, now)}.`;

// UpdateView.auto.waiting_for in a sentence: the node gives the reason the
// install waits as a phrase ("After today's vote.") or a sentence.
export function autoWaits(w) {
  const t = String(w || "").trim();
  if (!t) return VOTE_WAIT;
  const said = /^(after|once|when|until|before|at)\b/i.test(t) ? tr`It installs by itself ${t.charAt(0).toLowerCase()}${t.slice(1)}` : t;
  return /[.!?]$/.test(said) ? said : `${said}.`;
}

// Settings › About: the automatic updates switch, in effect at once like
// the check's above it. Only where this install updates by itself
// (UpdateView.auto: not a development build, an archive unpacked by hand,
// a shared AppImage or a Mac set up in Terminal). While the check is off it can
// be turned off but not on, and says why; while the updater can't install
// here, its line takes the promise's place.
function autoRow(S, A, can) {
  const u = updateView(S);
  const a = u && u.auto;
  if (!a) return null;
  const shown = S.updAutoPending != null ? S.updAutoPending : !!a.on;
  const check = S.updCheckPending != null ? S.updCheckPending : !!u.check;
  // On with the check off: why nothing installs, in the promise's place;
  // off with the check off: why it can't go on, under the words.
  // The app's own words first, when it couldn't set the updater up (rc.26).
  const blocked = appUpdaterFailed(S) || (a.state === "BLOCKED" && a.blocked ? a.blocked : null);
  const image = u.install === "appimage";
  const onWords = image ? "Stop and reopen the validator after it replaces the AppImage." : AUTO_ON_WORDS;
  const offWords = image ? "Download each new AppImage from the Update page." : AUTO_OFF_WORDS;
  const words = !shown ? offWords : !check ? AUTO_NEEDS_CHECK : blocked || onWords;
  return h("div.setrow.updrow", { id: "update-auto" },
    h("div", h("b", tr("Install updates automatically")), h("span", words), !check && !shown ? h("span.autonote", AUTO_NEEDS_CHECK) : null),
    h("div.val", switchEl(shown, async (v) => {
      S.updAutoPending = v;
      // On: what the updater's last status says blocks it, if anything
      // (the node passes it on while off).
      await A.control({ command: "configure", update_auto: v }, v ? (a.blocked ? `Automatic updates are on. ${a.blocked}` : "Automatic updates are on.") : image ? offWords : "You now install each update yourself, from the Update page.");
      S.updAutoPending = null;
      A.rerender();
    }, (!check && !shown) || !can("update_auto"), tr("Install updates automatically"))));
}
// About's newest release: a link to Update when it's another one; when
// it was checked is Update's to say.
function newestRow(S) {
  const u = updateView(S);
  if (!u || !u.latest) return null;
  return [h("dt", tr("Newest release")), h("dd", u.newer ? h("a", { href: "/update", "data-nav": "" }, tr`${u.latest} is available`) : tr("This one")),
    // Every release's notes, as the node keeps them (notes.js).
    h("dt", tr("Release notes")), h("dd", h("a", { href: "/releases", "data-nav": "" }, tr("Every release, newest first")))];
}

// Settings › Appearance: UTC, or this computer's time beside it (B134: a
// tester, "It can dox someone's geographical region/timezone if they
// screenshot the validator without realizing"; agreed: "yes good
// idea"). Saved in config.toml (`[ui] local_time`, off by default) and in
// effect at once, here and in `validator status` (node api.rs configure).
// An older node without it: no row, and the page stays in UTC.
function timeRow(S, A, can) {
  if (!can("local_time")) return null;
  const on = S.localTimePending != null ? S.localTimePending : localTimeOf(S.setup);
  return h("div.setrow", { id: "time-shown" },
    // What it does in the row's second line, no How? (rc.18).
    h("div", h("b", tr("Show this computer's time")), h("span", tr("Off by default, so a screenshot doesn't show your time zone.")), h("span", tr("When on, times show in local time, with UTC beside them."))),
    h("div.val", switchEl(on, async (v) => {
      S.localTimePending = v;
      A.rerender();
      const r = await A.control({ command: "configure", local_time: v }, v ? "Times now show in this computer's time, with UTC beside them." : "Times now show in UTC.");
      if (!r) S.localTimePending = null;
      A.rerender();
    }, false, tr("Show this computer's time"))));
}

// A saved change the running validator hasn't taken yet: a switch or the
// country, as Settings marks them "after a restart".
function pendingRestart(S) {
  const su = S.setup || {};
  const cfg = su.settings || {};
  const saved = su.settings_saved || null;
  const pend = S.cfgPending || {};
  if (Object.keys(pend).length) return true;
  if (S.lanPending != null) return true;
  if (!saved) return false;
  return ["tor_enabled", "publish_country", "python", "outside_lookup", "ui_lan", "hide_block_turns"].some((k) => saved[k] != null && cfg[k] != null && !!saved[k] !== !!cfg[k])
    || (Object.prototype.hasOwnProperty.call(saved, "country") && (saved.country || null) !== (cfg.country || null) && !(S.session && S.session.mode === "node" && !S.session.admin));
}

// Settings › Privacy's "Proxy for Tor": the proxy Tor goes through, a box
// to set or change it, and this computer's own with "Use it".
function proxyRows(S, A, cfg, tw, row, act) {
  const admin = !!(S.session && S.session.admin);
  // In effect now: the status's (a change is in effect at once; the
  // running settings are the start's). A page that can only look reads
  // that one is used, not where.
  const set = tw.proxyUrl || null;
  const sys = tw.systemProxy;
  const words = set ? tr`Tor goes through the proxy at ${proxyAddress(set)}.` : tw.proxy ? tr("Tor goes through a proxy you set.")
    : tr("None. Tor connects without one.");
  // Saved for the next start (a validator with its own onion service).
  const saved = S.setup && S.setup.settings_saved;
  // settings_saved is there only when the file differs: no tor_proxy in
  // it is none.
  const next = saved ? saved.tor_proxy || null : undefined;
  const pending = next !== undefined && next !== set && !(next === null && !tw.proxy)
    ? h("p.cap.mt8", next ? tr`Tor goes through the proxy at ${proxyAddress(next)} from the next start.` : tr("Tor connects without a proxy from the next start.")) : null;
  const box = S.proxyEdit ? (() => {
    const inp = h("input.input", { type: "text", spellcheck: "false", id: "torproxy", "aria-label": tr("Proxy for Tor"), placeholder: "127.0.0.1:7890, or socks5://127.0.0.1:7891" });
    inp.value = set || sys || "";
    return h("div.pastebox", inp,
      h("div.btns.mt12", btn(tr("Save proxy"), { cls: "btn-sm btn-primary", on: async () => { const r = await setProxy(A, inp.value.trim(), "Tor goes through this proxy now."); if (r) S.proxyEdit = false; A.rerender(); } }),
        set ? btn(tr("Stop using it"), { cls: "btn-sm btn-ghost", on: async () => { await setProxy(A, "", "Tor connects directly again."); S.proxyEdit = false; A.rerender(); } }) : null,
        h("button.btn.btn-sm.btn-quiet", { type: "button", onclick: () => { S.proxyEdit = false; A.rerender(); } }, tr("Cancel"))));
  })() : null;
  return [
    row(tr("Proxy for Tor"), words, [set || tw.proxy ? h("span.mark.ok", icon("check"), tr("Set")) : null, admin && !S.proxyEdit ? act(set ? tr("Change") : tr("Set a proxy"), () => { S.proxyEdit = true; A.rerender(); }) : null]),
    pending,
    box,
    sys && sys !== set && admin ? h("p.cap.mt8", { id: "systemproxy" }, tr`This computer's proxy: ${proxyAddress(sys)}. `, btn(tr("Use it"), { cls: "btn-sm btn-ghost", on: () => setProxy(A, sys, "Tor goes through this computer's proxy now.") })) : null,
  ];
}

// "Keep this computer awake while plugged in" (rc.27, node api.rs
// CONFIGURABLE keep_awake; validator keepawake.rs), on by default: on a Mac
// or a PC only, from a node that has the switch. The switch as config.toml
// has it now (in effect within seconds), and what the validator sees of
// power and sleep (StatusSnapshot.power, null until it says); null
// elsewhere.
export function awakeOf(S, O) {
  const su = S.setup;
  if (!su || !(su.configurable || []).includes("keep_awake") || (O.os !== "mac" && O.os !== "win")) return null;
  const p = (S.status && S.status.power) || null;
  return { on: !!(su.settings && su.settings.keep_awake), power: !!p, held: !!(p && p.kept_awake), battery: !!(p && p.on_battery),
    laptop: !!(p && p.battery), problem: (p && p.problem) || null, filevault: O.os === "mac" && !!(p && p.filevault) };
}
export const AWAKE_TITLE = "Keep this computer awake while plugged in";
export const AWAKE_LINE = "It signs and votes all day, and the screen still turns off.";
export const AWAKE_LAPTOP = "On battery or with the lid closed, it sleeps as usual.";
export const FILEVAULT = "After a restart, this Mac waits for your password to start.";

function ageLabel(age) {
  const { locale } = language();
  if (!locale.startsWith("en-") && Number.isFinite(age) && typeof Intl.RelativeTimeFormat === "function") {
    const time = new Intl.RelativeTimeFormat(locale);
    const seconds = Math.max(0, Math.round(age));
    const ago = seconds < 60 ? time.format(-seconds, "second") : time.format(-Math.floor(seconds / 60), "minute");
    return "· " + tr`Its newest block is from ${ago}.`;
  }
  return `· newest block ${elapsedWords(age * 1000)} old`;
}

export function settings(S, A, sub) {
  const st = S.status;
  const O = machine(S);
  const su = S.setup;
  const cfg = (su && su.settings) || {};
  const can = (f) => !!su && (su.configurable || []).includes(f);
  const set = (field) => (v) => A.control({ command: "configure", [field]: v }, null);
  const awake = awakeOf(S, O);
  // One row (14 Nov): its title, at most one or two short lines
  // (`sp`: a sentence, or a list of lines), and its control or status on
  // the title's line, at one height (app.css .setrow > .val). No How? in
  // a row: one link to Help at the card's foot (rc.18). A row with
  // nothing to show on the right has no value cell, so on a phone nothing
  // stands under its words.
  const row = (b, sp, val, cls, how) => {
    const lines = (Array.isArray(sp) ? sp : [sp]).filter((x) => x != null && x !== "").map((x) => h("span", typeof x === "string" ? rich(x) : x));
    const shown = [].concat(val == null ? [] : val).flat(Infinity).some((x) => x != null && x !== false);
    return h("div", { class: `setrow${cls ? " " + cls : ""}` }, h(how ? "div.hashow" : "div", h("b", b), ...lines, how ? [" ", how] : null), shown ? h("div.val", val) : null);
  };
  // A saved change shows on its switch, with when it applies, and a second
  // press undoes it ("Show my country" read Off after it
  // was saved On, and pressing it again wrote On again).
  const pend = S.cfgPending || (S.cfgPending = {});
  // config.toml's values where they differ from the running node's (a reload lost "On after a restart", and the switch read Off).
  const saved = (su && su.settings_saved) || null;
  const savedOf = (field, now) => (saved && saved[field] != null && !!saved[field] !== !!now ? !!saved[field] : undefined);
  // A change on its way shows on its switch, and is marked for the next
  // start only once the node says it waits (code review, rc.18: the mark
  // flashed on changes in effect at once).
  const busy = S.cfgBusy || (S.cfgBusy = {});
  const sw = (field, on, label) => {
    const later = field in pend ? pend[field] : savedOf(field, on);
    const waits = later !== undefined ? later : !!on;
    const shown = field in busy ? busy[field] : waits;
    return [waits !== !!on && !(field in busy) ? h("span.mark", icon("info", "g dim"), waits ? tr("On from the next start") : tr("Off from the next start")) : null,
      switchEl(shown, async (v) => {
        // A second press writes the running value back: the change undone.
        busy[field] = v;
        const r = await A.control({ command: "configure", [field]: v }, null);
        delete busy[field];
        if (r && (r.restart || (r.warnings || []).some((w) => /restart/i.test(w)))) pend[field] = v;
        else if (r) delete pend[field];
        A.rerender();
      }, !can(field), label)];
  };
  const act = (label, on) => h("button.btn.btn-sm.btn-ghost", { type: "button", onclick: on }, label);
  const sec = sub === "access" ? "Access" : "Privacy";
  // Sections on this page, then the pages Settings opens (with an arrow).
  const nav = h("nav.setnav", { "aria-label": tr("Settings sections") }, ["Privacy", "Peers", "Ethereum", "Your key", "Appearance", "Where it lives", "About", "Advanced", O.This, "Access", "Updates", "Leave"].map((x) => {
    // This machine's status page is the top bar's chip, hidden on a phone,
    // so Settings links it too (B59).
    const away = x === "Access" || x === "Leave" || x === "Updates" || x === O.This;
    const href = x === O.This ? "/this" : x === "Access" ? "/settings/access" : x === "Leave" ? "/leave" : x === "Updates" ? "/update" : `/settings${x === "Privacy" ? "" : "#" + x.toLowerCase().replace(/ /g, "-")}`;
    return h("a", { class: [x === sec ? "on" : null, away ? "away" : null].filter(Boolean).join(" ") || null, href, "data-nav": href.includes("#") ? null : "", "aria-current": x === sec ? "page" : null }, x === O.This ? x : tr(x), away ? icon("arrow", "g") : null);
  }));
  // The port this page answers on, for the SSH line (it
  // said 6529 whatever the node's port; B130: each install has its own).
  const port = (/:(\d+)$/.exec(String((S.session && S.session.bind) || location.host || "")) || [])[1] || location.port || "PORT";
  let panels;
  if (sub === "access") {
    const lanNow = !!(S.session && S.session.lan);
    const lanSaved = saved && saved.ui_lan != null ? saved.ui_lan : cfg.ui_lan != null ? cfg.ui_lan : lanNow;
    const lanPending = S.lanPending != null ? S.lanPending : lanSaved !== lanNow ? lanSaved : null;
    const lanShown = lanPending != null ? lanPending : lanNow;
    // Where it answers, while it does: the address node-ui finds on a
    // private or local network (session lan_at, rc.26); none from an
    // older validator.
    const lanAt = lanNow && S.session.lan_at ? h("span.mono", S.session.lan_at) : null;
    const opens = lanAt ? ["A phone opens it at ", lanAt, " with a one-time link"] : ["A phone opens it with a one-time link"];
    // How long a link's sign-in lasts: 7 days, or until a restart, since
    // sessions live in the validator's memory (auth.rs SESSION_TTL).
    const lasts = "Its sign-in lasts 7 days, or until the validator restarts.";
    // A data center with it on (rc.26): the private network is
    // the data center's, and the safe way in is an SSH tunnel, said in the
    // card with the SSH commands. rc.26: each thing once, and the
    // whole screen within a phone's first screen of 90 words
    // (access26.test.mjs).
    const dc = O.rack && lanNow;
    // The SSH card (Linux and a Pi) says where the commands are; a screen
    // without it says so in the line.
    const sshCard = O.os !== "win" && O.os !== "mac";
    const advanced = () => h("a", { href: "/settings#advanced", "data-nav": "" }, tr("Settings, under Advanced"));
    // Windows (rc.27): its firewall blocks other devices until the automatic
    // updater's task adds a rule as SYSTEM, at startup and every 15 minutes
    // (validator firewall.rs; session firewall). Said only while phones
    // can't get in: in place of the sign-in line while it waits, in place
    // of the phone's line when Windows refused the rule. Only while Access
    // is on and its switch shows on: saved off, the task takes the rule away
    // (rc.27). The 15 minutes only while the updater has run within
    // the hour (AutoView.updater_ran_unix); without it no rule comes, as
    // with a service set up in a terminal.
    const fw = lanNow && lanShown ? S.session.firewall : null;
    const auto = S.status && S.status.update && S.status.update.auto;
    const ran = auto && auto.updater_ran_unix;
    const updaterRuns = ran != null && S.now() - ran < UPDATER_FRESH;
    const waits = fw !== "pending" ? null
      : updaterRuns ? "Windows Firewall lets phones in within 15 minutes."
        : "Phones get in once the automatic updater has run. A validator installed from a terminal has none.";
    // What follows the phone's line: the link's day and the sign-in; while
    // it waits, the wait in place of the sign-in; with no updater run, its
    // two sentences in place of both, within the 90 words.
    // Made here (0.30): another device's link, or this computer's, each
    // once within 5 minutes (auth.rs NETWORK_LOGIN_TTL, LOCAL_LOGIN_TTL).
    const linkDay = "Each link works once, within 5 minutes.";
    const after = !waits ? `${linkDay} ${lasts}` : updaterRuns ? `${linkDay} ${waits}` : waits;
    const blocked = fw === "blocked" ? h("p.cap", icon("alert", "g bad"), tr(" Windows Firewall still blocks phones, because the validator couldn't add its rule.")) : null;
    panels = [h("div.card", h("span.label", tr("Access")),
      // The switch shows what was saved, and says when it applies; a second
      // press undoes it (it showed Off after "Saved" and
      // could not be turned back).
      // rc.26: it said "never answers on the internet", and on
      // a server with a public address it did. Now node-ui answers only
      // this computer and browsers on private and local networks (lan.rs),
      // over plain HTTP. The row keeps to two short lines (ui-words.md); how
      // a phone gets in, and for how long, is in the line under it.
      row("Open this page from your phone or another computer at home", "When on, browsers on private and local networks can open it too. Its traffic isn't encrypted, so use it only on networks you trust.", [lanPending != null ? h("span.mark", icon("info", "g dim"), lanPending ? "On from the next start" : "Off from the next start") : null, switchEl(lanShown, (v) => { S.lanPending = v === lanNow ? null : v; A.control({ command: "configure", ui_lan: v }, v === lanNow ? "The setting is back as it was." : `Saved. It turns ${v ? "on" : "off"} the next time the validator service starts, ${nextStartWhen(S, O)}.`); }, !can("ui_lan"), "Open this page on the home network")]),
      dc ? h("div.mt8", h("p.cap", tr`It answers only on ${O.this}'s private network`, lanAt ? [", at ", lanAt] : null, ".", sshCard ? null : tr(" The safe way in is an SSH tunnel."), waits ? ` ${waits}` : null), blocked)
        // With it off, the phone's line says when it applies (rc.26:
        // it read as true under a switch that was off on Linux).
        : O.rack || O.os === "linux" || O.os === "pi" ? h("p.cap.mt8", ...(lanNow ? [...opens, ", which the validator prints."] : ["Once it's on, a phone opens it with a one-time link, which the validator prints."]), sshCard ? null : [tr(" The commands are in "), advanced(), "."])
          // The button only once the page answers at home (
          // it sat under a switch that was off).
          : lanNow ? h("div.mt8", blocked || h("p.cap", ...opens, `, made here. ${after}`), deviceLinks(S, A, null, false, { otherOnly: true, said: true }))
            : h("p.cap.mt8", tr("Make each phone's link here once it's on.")),
      h("hr.rule"), h("span.label", tr("Devices that can open this page")),
      h("ul.list.tight", h("li", icon(O.icon, "g dim"), h("span", h("b", O.This), " · always")))),
      // SSH and sudo only where they are this system's words (Linux commands on a Windows PC).
      sshCard ? h("div.card.mt20", h("span.label", tr("On a computer with no screen")), h("p.small", dc ? tr("An SSH tunnel is the safe way in. The commands are in ") : tr("Open it through SSH. The commands are in "), advanced(), ".")) : null];
  } else {
    // "Add bridges" on the Tor screens lands here with the box open: how to
    // get bridge lines by hand and where they go.
    if (S.wantHash === "bridges" && can("bridges")) S.bridgeEdit = true;
    // B139: lines a start left out (config.toml's, node api.rs
    // bad_bridges), each by its start and why, and one click removes them
    // (no restart: the validator already runs without them).
    const badLines = (saved ? saved.bad_bridges : cfg.bad_bridges) || [];
    const badWhy = (b) => (b.why === "WEB_ADDRESS" ? tr("The address of the page that gives bridge lines, not a line itself.")
      : b.why === "TRANSPORT" ? tr`Needs ${b.transport}, which this validator doesn't have.`
        : b.why === "NO_PROGRAM" ? tr`Needs ${b.transport}, and Tor's bridge program isn't beside the validator.` : tr("Tor can't read it as a bridge line."));
    const badCard = badLines.length && can("bridges") ? h("div.card.tight.bad-card.mt12", { id: "bridges-skipped" },
      h("b.bad", badLines.length === 1 ? tr("Tor skips a bridge line it can't use.") : tr`Tor skips ${badLines.length} bridge lines it can't use.`),
      h("ul.list.tight.mt8", badLines.map((b) => h("li", h("span", h("span.mono", b.line), h("br"), h("span.small", badWhy(b)))))),
      h("p.small.mt8", tr`${O.This} runs without ${badLines.length === 1 ? "it" : "them"}.`),
      h("div.btns.mt12", btn(badLines.length === 1 ? "Remove it" : "Remove them", { cls: "btn-sm btn-primary", on: () => A.control({ command: "configure", remove_bad_bridges: true }, badLines.length === 1 ? "Removed the line." : "Removed the lines.") }))) : null;
    const bridgeBox = [badCard, S.bridgeEdit ? (() => {
      // Plain lines, which BRIDGES_AT gives; from rc.8 obfs4 lines work as
      // they are too (lyrebird ships, node-net hosts.rs).
      // B139: the address and its Copy are step 1, apart from the box, and
      // the box checks each line as it is typed or pasted (lib.js
      // bridgeCheck); the node's refusal at save shows under it too. What
      // was typed stays across the page's redraws.
      const ta = h("textarea.input", { id: "bridgelines", rows: 4, spellcheck: "false", autocomplete: "off", "aria-label": tr("Bridge lines, one per line"), "aria-describedby": "bridgecheck", placeholder: "192.0.2.10:443 <fingerprint>" });
      ta.value = S.bridgeText || "";
      const said = h("div#bridgecheck", { role: "status", "aria-live": "polite" });
      const show = (m) => { clear(said); if (m) said.appendChild(h("p.fielderr", icon("alert", "g bad"), h("span", m))); };
      show(S.bridgeErr);
      const check = (typing) => { S.bridgeText = ta.value; S.bridgeErr = bridgeCheck(ta.value, typing); show(S.bridgeErr); };
      ta.addEventListener("input", () => check(true));
      ta.addEventListener("paste", () => setTimeout(() => check(false), 0));
      ta.addEventListener("blur", () => check(false));
      // What to choose there, and why it is called "none" ("none" read as choosing no bridge).
      // The address that gives plain bridges, so there is nothing to pick
      // there (every reader read "none" as no bridge).
      // Written out, never a link: the page links off this machine only
      // for DB-IP's credit and the feedback wave (assets.rs).
      return h("div.pastebox", { id: "bridges" },
        h("div.card.tight", h("span.label", tr("1. Get bridge lines")), h("p.small", tr("To get some, open this address in a browser and copy the lines it shows. If this network blocks it, open it on another network, such as your phone's.")),
          // The site's name shown, the whole address copied.
          h("div.copyrow.mt8", h("span.mono", { title: BRIDGES_AT }, BRIDGES_SHOWN), h("button.btn.btn-sm.btn-ghost", { type: "button", "aria-label": tr("Copy the bridge page's address"), onclick: async () => { const ok = await copyText(BRIDGES_AT); A.flash(ok ? tr("Copied the address. Open it in a browser.") : tr("Couldn't copy here."), !ok); } }, tr("Copy address")))),
        h("label.label.mt20", { for: "bridgelines" }, tr("2. Paste the lines here")),
        h("p.small", tr("Paste the lines the bridge page gave you, one per line.")), ta, said,
        h("div.btns.mt12", btn(tr("Save bridges"), { cls: "btn-sm btn-primary", on: async () => {
          const r = await A.control({ command: "configure", bridges: ta.value.split(/\n+/).map((x) => x.trim()).filter(Boolean) }, null);
          // Refused: the node's words under the box, the lines kept.
          if (r) { S.bridgeEdit = false; S.bridgeText = ""; S.bridgeErr = null; } else { S.bridgeText = ta.value; S.bridgeErr = (S.flashMsg && S.flashMsg[1]) || "That didn't work."; S.flashMsg = null; }
          A.rerender();
        } }),
          h("button.btn.btn-sm.btn-quiet", { type: "button", onclick: () => { S.bridgeEdit = false; S.bridgeText = ""; S.bridgeErr = null; A.rerender(); } }, tr("Cancel"))));
    })() : null];
    const torCfg = saved && saved.tor_enabled != null ? saved.tor_enabled : cfg.tor_enabled;
    const torOn = torCfg != null ? torCfg : st.tor.enabled;
    const home = st.mode !== "rack";
    // P53 §15.2 step 3: switching Tor off at home asks first, and says what
    // it gives away; in a data center (rack mode) it is just a setting.
    const torSwitch = switchEl(!!torOn, (v) => {
      if (!v && home) { S.torConfirm = true; S.torFocus = true; A.rerender(); return; }
      S.torConfirm = false;
      A.control({ command: "configure", tor_enabled: v }, null);
    }, !can("tor_enabled"), tr("Private connection through Tor"));
    // Opened from Welcome's and Today's "Connect without Tor" too; "Keep
    // Tor on" takes the focus, so Enter cancels.
    if (S.wantHash === "tor-off" && home && torOn && !S.torConfirm) { S.torConfirm = true; S.torFocus = true; }
    if (S.torFocus) { S.torFocus = false; setTimeout(() => { const b = document.getElementById("keeptor"); if (b) b.focus({ preventScroll: true }); }, 0); }
    const torConfirm = S.torConfirm ? h("div.card.tight.bad-card.mt12", { role: "alertdialog", "aria-label": tr("Turn Tor off?"), id: "tor-off" },
      h("b.bad", tr("Turn Tor off on this home machine?")),
      h("p.small.mt4", tr`Other validators and the servers ${O.this} reads from would see its internet address. Next to your identity's public signatures, that can link your identity to your home's internet address. Turn it off only where Tor cannot work at all.`),
      h("div.btns.mt12", btn(tr("Keep Tor on"), { cls: "btn-sm btn-primary", id: "keeptor", on: () => { S.torConfirm = false; A.rerender(); } }),
        btn("Turn Tor off anyway", { cls: "btn-sm btn-ghost", on: async () => { S.torConfirm = false; await A.control({ command: "configure", tor_enabled: false }, null); A.rerender(); } }))) : null;
    // A change waiting for a restart says so on the row itself
    // (the switch showed off under "✓ Connected").
    const torAfter = torCfg != null && torCfg !== st.tor.enabled;
    const torPending = torAfter
      ? h("p.cap.mt8", torCfg ? tr`Tor turns on the next time the validator service starts. ${restartWords(S, O)}` : tr`Tor turns off the next time the validator service starts.${home ? " This computer's address is then visible." : ""}`) : null;
    // What Tor covers here, from the settings ("Ethereum
    // servers can't see" with Ethereum reached directly).
    const torEth = cfg.tor_ethereum != null ? cfg.tor_ethereum : st.tor.ethereum;
    // B119: off on this network only, by the holder's choice, with the way
    // back; a bridge it connected through, named.
    const tw = torWay(S);
    const torWords = !home ? tr("Off by default in a data center, where its address is public anyway.")
      : tw.direct ? tr`You chose to connect without Tor on this network. Elsewhere ${O.this} uses Tor.`
      : torOn ? (torEth ? tr`Validators and Ethereum servers can't see where ${O.this} is.` : isTest(S) ? tr`Other validators can't see where ${O.this} is.` : tr`Other validators can't see where ${O.this} is. Ethereum servers are reached directly and see its address.`)
        : tr("Validators and servers see its internet address, which shows roughly where it is.");
    // Server choice (P53 §15.2 step 2): remote servers, and the holder's own
    // node (both of its clients). Every answer is checked either way; the
    // row's line is serverWords'. The list opens from the row's status
    // line, "11 public servers · all answering".
    const srv = isTest(S) ? null : serverRows(S);
    const srvToggle = srv ? h("button.srvtoggle", { type: "button", "aria-expanded": S.srvOpen ? "true" : "false", "aria-controls": "serverlist", onclick: () => { S.srvOpen = !S.srvOpen; A.rerender(); } },
      srv.bad ? icon("alert", "g bad") : null, srv.summary, h("i.chev", { "aria-hidden": "true" })) : null;
    const serverBox = S.serverEdit ? (() => {
      const ta = h("textarea.input", { rows: 4, spellcheck: "false", "aria-label": tr("Ethereum servers, one per line"), placeholder: "One per line: the server's URL, or name=URL. Empty: automatic." });
      // Prefilled with the list in use: the chosen servers, else the
      // automatic ones (rc.3: the box was empty).
      ta.value = (cfg.servers && cfg.servers.length ? cfg.servers : (cfg.server_list || []).filter((e) => e.role === "execution").map((e) => `${e.name}=${e.url}`)).join("\n");
      return h("div.pastebox", h("p.small", tr("List the servers this validator reads Ethereum data from, in this order. Every answer is checked, so a bad server can only slow it down.")), ta,

        h("div.btns.mt12", btn("Save servers", { cls: "btn-sm btn-primary", on: async () => { await A.control({ command: "configure", servers: ta.value.split(/\n+/).map((x) => x.trim()).filter(Boolean) }, null); S.serverEdit = false; A.rerender(); } }),
          (cfg.servers && cfg.servers.length) ? btn("Back to automatic", { cls: "btn-sm btn-ghost", on: async () => { await A.control({ command: "configure", servers: [] }, null); S.serverEdit = false; A.rerender(); } }) : null,
          h("button.btn.btn-sm.btn-quiet", { type: "button", onclick: () => { S.serverEdit = false; A.rerender(); } }, tr("Cancel"))));
    })() : null;
    const ownBox = S.ownEdit ? (() => {
      const ex = h("input.input", { type: "text", spellcheck: "false", "aria-label": tr("Execution client URL"), placeholder: tr("Your execution client's URL (usually port 8545)") });
      const be = h("input.input.mt8", { type: "text", spellcheck: "false", "aria-label": tr("Consensus client beacon API URL"), placeholder: tr("Your consensus client's beacon API URL (usually port 5052)") });
      ex.value = cfg.own_node || "";
      be.value = cfg.own_node_beacon || "";
      return h("div.pastebox", h("p.small", tr("Enter both of your node's clients. This validator's signatures then say it read your own node, and it still checks every answer against its own light client.")), ex, be,
        h("div.btns.mt12", btn("Save my node", { cls: "btn-sm btn-primary", on: async () => { const r = await A.control({ command: "configure", own_node: ex.value.trim(), own_node_beacon: be.value.trim() }, null); if (r) { S.ownEdit = false; } A.rerender(); } }),
          cfg.own_node ? btn("Stop using it", { cls: "btn-sm btn-ghost", on: async () => { await A.control({ command: "configure", own_node: "" }, null); S.ownEdit = false; A.rerender(); } }) : null,
          h("button.btn.btn-sm.btn-quiet", { type: "button", onclick: () => { S.ownEdit = false; A.rerender(); } }, tr("Cancel"))));
    })() : null;
    panels = [h("div.card", { id: "privacy" }, h("span.label", tr("Privacy")),
        row(tr("Private connection (Tor)"), torWords, [torAfter ? h("span.mark", icon("info", "g dim"), torCfg ? tr("On from the next start") : tr("Off from the next start"))
          : tw.direct ? [h("span.mark", icon("alert", "g bad"), "Off on this network"), S.session.admin ? btn("Use Tor here again", { cls: "btn-sm btn-ghost", on: () => A.control({ command: "use_tor_here" }, `${O.This} uses Tor on this network again.`) }) : null]
          : tw.ready ? h("span.mark.ok", icon("check"), tw.via && tw.via !== "relays" ? tr`Connected by ${bridgeName(tw.via)}` : tr("Connected"))
          : tw.relays ? h("span.mark", icon("alert", "g bad"), tr("Through your relays"))
          : tw.lost ? h("span.mark", icon("busy", "g you"), tr("Reconnecting"))
          : tw.offline ? h("span.mark", icon("alert", "g bad"), tr("No internet"))
          : tw.portal ? h("span.mark", icon("alert", "g bad"), tr("Sign-in needed"))
          : tw.proxyDown ? h("span.mark", icon("alert", "g bad"), tr("Proxy not answering"))
          : torStuck(st) ? h("span.mark", icon("alert", "g bad"), tr("Blocked"))
          : tw.trying && tw.trying !== "relays" ? h("span.mark", icon("busy", "g you"), tr("Trying bridges"))
          : tw.use === "OFF" && home ? h("span.mark", icon("alert", "g bad"), tr("Not private")) : null, tw.direct ? null : torSwitch], "torrow"),
        torConfirm, torPending,
        // W10 (13 Nov): Hide which blocks are mine ([tor]
        // hide_block_turns), off by default. A block-sized message every
        // slot, so its turns don't show by the size or count of what it
        // sends; when blocks come in still can. Only at a home
        // whose way out is Tor: a Bootstrap sends its own messages as they
        // are, so there it does nothing. Shown wherever it is on, though,
        // so it can be turned off. The figure is the node's, from the rule
        // in force; the switch shows config.toml's value, marked until the
        // next start takes it.
        // Where it does nothing, the row says so instead of a cost.
        can("hide_block_turns") && home && (hideApplies(st) || cfg.hide_block_turns || (saved && saved.hide_block_turns))
          // What it does and what it costs in the row's two lines, no How?
          // (the row pattern, 14 Nov: one How? a card, the
          // bridges').
          ? row(tr("Hide which blocks are mine"), hideApplies(st) ? [tr`Every ${slotSeconds(S)} seconds it sends a block or padding, so those messages don't show which blocks are yours.`, tr`About ${hideUpload(S)} a day more upload, and up to as much more download when blocks are full.`] : hideDoesNothing(st), sw("hide_block_turns", cfg.hide_block_turns, "Hide which blocks are mine"))
          : null,
        // A block sent as it was (late, or no peer took the message) showed
        // the account: the row says so, as the privacy line stops saying its
        // blocks can't be told from padding (views.js torSees). Counted since
        // it was turned on, across starts.
        hideApplies(st) && blocksShown(st)
          ? h("p.cap.mt8", hideShownWords(blocksShown(st), st.net.turns_shown_last_unix))
          : null,
        // Welcome's definition (no word said what a
        // bridge is), in the row's line: no How? in Settings, the card's
        // foot link says the rest (rc.18). "an unlisted entrance" read as something illegal.
        row(tr("Bridges"), [tr("A bridge is a way into Tor that isn't on public lists, so networks that block Tor often miss it."), st.tor.bridges ? tr`${plural(st.tor.bridges, "bridge")} added, in place of Tor's built-in ones.` : tr("The validator tries Tor's built-in bridges by itself. Bridges you add here replace them.")], can("bridges") ? act(st.tor.bridges ? tr("Change bridges") : tr("Add bridges"), () => { S.bridgeEdit = true; A.rerender(); }) : h("span.cap", tr("Not in this version"))),
        bridgeBox,
        // Never try Tor's plain relays, where a node offers
        // it (configurable always_bridge). Off by default. Not while the
        // holder has bridges of their own, which are then the only way in.
        can("always_bridge") && home && !st.tor.bridges ? (() => {
          const ab = saved && saved.always_bridge != null ? saved.always_bridge : !!cfg.always_bridge;
          return row("Always use a bridge", "For networks that watch for Tor. Connecting can take longer.", switchEl(ab, (v) => A.control({ command: "configure", always_bridge: v }, null), false, "Always use a bridge"));
        })() : null,
        // rc.8: ask the Tor Project's bridge service when the
        // built-in bridges fail (configurable bridge_service). On by default.
        // Not while the holder has bridges of their own: the validator uses
        // those in place of the built-in ones and never asks the service
        // then (rc.25: the row showed on, and did nothing).
        can("bridge_service") && home && !st.tor.bridges ? (() => {
          const on = saved && saved.bridge_service != null ? saved.bridge_service : cfg.bridge_service !== false;
          return row("Ask the Tor Project for bridges", "When the built-in bridges fail.", switchEl(on, (v) => A.control({ command: "configure", bridge_service: v }, null), false, "Ask the Tor Project for bridges"));
        })() : null,
        // rc.13: Tor through a proxy program on this
        // computer, only by the holder's choice; in effect at once
        // (configurable tor_proxy). The one row that says the address.
        can("tor_proxy") && home && torOn ? proxyRows(S, A, cfg, tw, row, act) : null,
        // rc.10: a Tor report in one press, what Tor tried on this
        // network, to paste where you ask for help (node-api diagnose.rs).
        tw.use !== "OFF" && !tw.direct ? row(tr("Tor report"), tr("What Tor tried on this network. Paste it when you ask for help."), S.torReport && S.torReport.text && S.torReport.made_unix ? h("span.cap", tr`Made at ${here(S.torReport.made_unix)}`) : act(S.torReportBusy ? tr("Making the report…") : tr("Make a report"), () => makeTorReport(S, A))) : null,
        tw.use !== "OFF" && !tw.direct && (S.torReport || S.torReportBusy) ? h("div.mt12.mb16", torReportBody(S, A)) : null,
        // Your location, one group under its own label (14 Nov), and
        // the card's one link to Help at its foot.
        h("div.setgroup", { id: "location" }, h("span.label", tr("Your location")),
          ...locationRows(S, A, O, { row, sw, can, act }),
          h("p.cap.mt12", tr("Daily reports are public. "), helpLink("privacy", null, tr("What leaves your computer"))))),
      h("div.card.mt20", { id: "ethereum" }, h("span.label", tr("Ethereum")),
        // Where it reads Ethereum and how up to date it is, in a holder's
        // words (B43; 14 Nov: "Ethereum on this computer",
        // "✓ Up to date · checked 18 min ago"). The age is the newest final
        // block's it has checked (DataView.anchor_block_unix), so said as
        // the block's age, never as the time of a check (rc.18:
        // "checked up to" read oddly); not up to date, the state's own line
        // in the signatures' place.
        isTest(S) ? null : (() => {
          const e = ethState(S);
          const fresh = !e.failing && e.state === "done" && !(st.data.failing && st.data.failing.words);
          const age = blockAge(st, S.now ? S.now() : st.now_unix);
          return row(tr`Ethereum on ${O.this}`, fresh ? tr`${O.This} checks the signatures on every Ethereum block, so no server can fake one.` : ethLine(S, e),
            fresh ? h("span.mark.ok", icon("check"), tr("Up to date"), age != null ? h("span.ethage", ageLabel(age)) : null)
              : h("span.cap", e.failing ? tr("Not up to date") : e.right === "behind" ? tr("Behind") : e.link ? tr("No server answers") : tr("Not up to date yet")), "ethrow");
        })(),
        // A test network reads a recorded history: no server is used
        // ("Automatic: 2 public servers" on a devnet).
        isTest(S) ? row(tr("Servers"), tr("Not used on a test network, which reads a recorded history instead of Ethereum."), h("span.cap", tr("Not used")))
          : row(tr("Servers"), [srvToggle, serverWords(S)],
            can("servers") && !S.serverEdit ? act((cfg.servers && cfg.servers.length) ? tr("Change servers") : tr("Use my own servers"), () => { S.serverEdit = true; A.rerender(); }) : h("span", (cfg.servers && cfg.servers.length) ? tr("Chosen") : tr("Automatic")), "srvrow"),
        srv && S.srvOpen ? srv.list : null,
        isTest(S) ? null : serverBox,
        // What the reports say of an own node: its clients and versions
        // while its cross-check passes (node-compute source.rs), else the
        // checked server's name, as without one.
        row(tr("Your own Ethereum node"), cfg.own_node ? tr`Used first: ${cfg.own_node}${cfg.own_node_beacon ? ` and ${cfg.own_node_beacon}` : ""}.` : tr("Optional. If you run one, the validator reads from it first, and daily reports say so while it passes the checks."),
          [cfg.own_node ? h("span.mark.ok", icon("check"), tr("Set")) : null, can("own_node") && !S.ownEdit ? act(cfg.own_node ? tr("Change") : tr("Use my node"), () => { S.ownEdit = true; A.rerender(); }) : (cfg.own_node ? null : h("span.cap", tr("Not in this version")))]),
        ownBox,
        // A plain reason beside a switch that can't move here (
        // config syntax and a bare "Off").
        can("python") || cfg.python ? row(tr("A third check (Python)"), can("python") ? "Runs the Python reference too. It needs Python 3.10." : tr("Runs the Python reference too. It is on here."),
          sw("python", !!cfg.python, "A third check in Python")) : null,
        h("p.cap.mt12", helpLink("day", "ethereum", tr("What it reads from Ethereum")))),
      // Only what this release can set (node api.rs CONFIGURABLE): the key's
      // row, under its own title ("Power and password"
      // over no power and no password setting).
      h("div.card.mt20", { id: "your-key" }, h("span.label", awake || can("run_before_login") ? tr("Power and your key") : tr("Your validator key")),
        // rc.27: in effect within seconds, so never "from the next start".
        // Two lines at most: what it does, then why it didn't take, else a
        // laptop's lid.
        awake ? row(AWAKE_TITLE, [AWAKE_LINE, awake.on && awake.problem ? h("span.bad", awake.problem) : awake.laptop ? AWAKE_LAPTOP : null],
          sw("keep_awake", awake.on, AWAKE_TITLE)) : null,
        O.os === "mac" && can("run_before_login") ? row(tr("Sign even when no one is logged in"), tr("Runs before login, after a power cut. macOS asks you once."), sw("run_before_login", false, "Sign before login")) : null,
        // rc.5 keeps the key's password in a file beside the key and never
        // asks for one (B76: no password state), the reason first
        // ("a lock with the key taped to it").
        // The state in the row, the password's file behind its How?
        // ("a password on a sticky note").
        row(tr("Where it's kept"), tr`On ${O.this} only, with its password in a file beside it, so the validator starts by itself.`),
        // The card's one link, at its foot (14 Nov).
        h("p.cap.mt12", h("a.howmore", { href: "/keys/how", "data-nav": "" }, tr("How keys work"), " ", icon("arrow", "gi")))),
      // How the page looks, apart from what the validator does.
      h("div.card.mt20", { id: "appearance" }, h("span.label", tr("Appearance")),
        timeRow(S, A, can),
        row(tr("Motion"), tr("Text and the circle move into place as a page opens."), switchEl(store("validator.motion") !== "off", (v) => { store("validator.motion", v ? null : "off"); }, false, tr("Motion"))),
        row(tr("Theme"), S.session && S.session.admin ? tr("The validator keeps your choice.") : tr("This browser remembers your choice."), themeChoice(S, A))),
      whereCard(S, O),
      h("div.card.mt20", { id: "about" }, h("span.label", tr("About")),
        autoInstalls(S) ? h("p.small.mb16", h("b", tr("Only releases 6529 signed install by themselves.")), tr(" Nobody else can change the program on your computer."))
          // On, but the updater can't install here now: its line says why.
          : autoBlocked(S) ? h("p.small.mb16", h("b", tr("Updates don't install by themselves now.")), tr(" The line under Install updates automatically says why."))
            : h("p.small.mb16", h("b", tr("You install every update yourself.")), tr(" Nobody else, 6529 included, can change the program on your computer.")),
        updateRow(S, A, can),
        autoRow(S, A, can),
        h("dl.kv",
          // A test network reads no Ethereum, so no date. The deadline with what to do (an expiry date with no next step).
          // The version and its last day, the reason on Updates
          // (a paragraph in a row of facts).
          h("dt", tr("Version")), h("dd", versionWords(runningVersion(S))),
          // No horizon date here (rc.25: only the node's alert says
          // it, from 48 hours before it).
          updateBy(S) == null ? [h("dt", tr("Reads")), h("dd", tr("A recorded test history"))] : null,
          h("dt", tr("Updates")), h("dd", autoInstalls(S) ? tr("By themselves, after the day's vote") : autoBlocked(S) ? tr("By hand for now") : tr("Only when you install them")),
          newestRow(S),
          // What the tag is ("is there a 1.3?").
          h("dt", tr("Rules")), h("dd", "TDH v1.4"),
          h("dt", tr("Network")), h("dd", isTest(S) ? tr`Test network “${st.network.chain_id}”` : tr("Main network"))),
        // What rc.5 means is said on Updates (
        // trivia here).
        // DB-IP's credit and licence, here and not in Privacy.
        publicLabel(st) && publicLabel(st).ipData ? ipCredit("p.cap.mt8", { about: true }) : null,
        // Said with how a restart happens here (no way to
        // restart a Pi's service from the page).
        // The app has no window to quit, and opening it again doesn't
        // restart a running validator (launcher.sh): restart the computer.
        // Only while a change waits for one (the
        // note pointed at no mark).
        can("tor_enabled") ? (pendingRestart(S) ? h("p.cap.mt12", tr`Changes marked “from the next start” take effect the next time the validator service starts, ${nextStartWhen(S, O)}. ${restartWords(S, O)}`) : null) : h("p.cap.mt12", tr("This version shows its settings here. Change them in the validator's settings file.")),
        // The card's one link, at its foot (rc.18: it sat mid-card).
        updateView(S) ? h("p.cap.mt12", helpLink("privacy", "updates", tr("What the update check sends"))) : null),
      advancedCard(S, O, port)];
    panels.splice(1, 0, peersCard(S, A) || peersFallback(S, A, O, can));
  }
  // The line of belonging leads the page (the last line of
  // the last card).
  const main = mainOf(page(h("span.label", tr("Settings")), tr`${O.This}'s validator.`, belonging(S)), h("section.set", nav, h("div.setmain", panels)));
  return { top: { on: "settings" }, main, tab: "settings", title: tr("Settings") };
}

// Where the validator lives on this machine (B52: "all i see is a
// webpage at 127.x"): the program, the data folder, the service and how to
// stop, start or remove it, and who can reach this page.
function whereCard(S, O, first) {
  const su = S.setup || {};
  const pl = su.places || {};
  const bind = String((S.session && S.session.bind) || "");
  const local = /^(127\.|\[::1\]|localhost)/.test(bind) || !bind;
  const row = (k, v, sub) => [h("dt", k), h("dd", v, sub ? h("span.sub", sub) : null)];
  const test = isTest(S);
  // A Mac runs the app as you, in your Library; a validator set up in
  // Terminal as a system service keeps its folder in /Library instead.
  const macSvc = macService(S, O);
  const svc = test ? [tr("Started from a terminal"), tr("A test validator runs until you stop it there.")]
    : O.os === "win" ? ["6529 Validator service, in the Services app", tr("Windows starts it with the computer, before anyone logs in, so it signs even when nobody is logged in.")]
      : macSvc ? [tr("A system service, set up in Terminal"), tr("macOS starts it with the computer.")]
      : O.os === "mac" ? [tr("A background item that macOS starts when you log in"), [h("span.nowrap", tr("System Settings › General › Login Items")), " (Login Items & Extensions on newer macOS) lists it under Allow in the Background, as 6529 Collection LLC (the maker of 6529 Validator)."]]
        : ["6529-validator (systemd)", tr("Linux starts it with the computer.")];
  // Uninstalling keeps the key and data on every system unless the folder
  // is deleted too (launcher.sh, validator.wxs), so the way out is Leave,
  // which stops this computer's key first, if the authorization lists it,
  // and never another computer's unless asked (rc.20).
  const L = S.status ? leaveKeys(S) : null;
  const leave = !L || !L.listed ? tr`It shows how to remove the app and its folder.${L && L.others.length ? tr` ${O.This}'s key isn't in your authorization, so there's no key to stop.` : ""}`
    : L.others.length ? tr`It stops ${O.this}'s key first, then shows how to remove the app and its folder. ${othersKeep(L.others.length)}`
      : tr("It stops your keys first, then shows how to remove the app and its folder.");
  // Three kinds of stopping, each with when to choose it (Pause, Login Items and Stop the keys, with no way to choose; "on
  // the This Mac page" on that page itself).
  // Pause only where This computer offers it (a key that can sign).
  // The ways to stop said as a choice, each with what it
  // does and for how long. Windows starts the service again with the PC
  // (service.rs: start= delayed-auto), so its Stop is until the next
  // restart, never "completely"; a paused validator stays paused across a
  // restart (books.rs Settings.signing_paused).
  // "which one for a holiday?": each way led by when to
  // choose it, and the keys' end said with the way back ("for good" read
  // as a good thing, and frightened beside Pause).
  // rc.18: three paragraphs under Stop and start. The break and
  // the off switch, a line each; ending the keys is Uninstall's and
  // Leave's.
  const pause = canPause(S) ? (first ? "For a break, press Pause signing on this page." : ["For a break, press Pause signing in ", h("span.nowrap", tr`Settings › ${O.This}`), "."]) : null;
  // With the app (crates/app), its menu turns the program off and on:
  // `validator service stop` keeps it off after a restart until Start,
  // and on a Mac the app's LaunchAgent stays disabled until Start.
  // The menu item reads "Start the validator service" while it is off
  // (crates/app sm/window.rs service_text). Review, rc.18: say how to
  // start it again, and never make the menu item a sentence's subject.
  const menuOff = (where) => tr`To turn it off, choose Stop the validator service in the 6529 Validator menu ${where}. It stays off, even after a restart, until you choose Start the validator service.`;
  const off = O.os === "win" ? menuOff(tr("by the clock"))
    : macSvc ? "To turn it off, stop the validator service as an administrator in Terminal."
      : O.os === "mac" ? menuOff(tr("in the menu bar"))
        : ["To turn it off until ", O.this, " restarts, type ", h("span.mono", "sudo systemctl stop 6529-validator"), " in a terminal, and ", h("span.mono", "sudo systemctl start 6529-validator"), " to turn it on."];
  const stop = test ? null : [pause, off].filter(Boolean);
  // Who can read the folder, as each system has it: on a Mac the app runs
  // as you, in your user folder (packaging/macos/launcher.sh).
  const folder = macSvc ? tr("It holds the validator key, its signing record and its settings file (config.toml). Only the validator's service account and administrators can read it.")
    : O.os === "mac" ? tr("It holds the validator key, its signing record and its settings. It's in your user folder, and Time Machine leaves it out.")
    : O.os === "win" ? tr("It holds the validator key, its signing record and its settings file (config.toml). Only the validator's service and administrators can read it.")
      : tr("It holds the validator key, its signing record and its settings file (config.toml). Only the validator's own account can read it.");
  // On This computer a closed fold under the status (status first); in Settings its own card.
  const label = h("span.label", tr("Where it lives"));
  // "Hidden on this page": a page that can only look isn't sent paths
  // ("Not known to this page", not known what?).
  // Stopping and removing on rows of their own.
  // "is this page on the internet?".
  const facts = [
    [tr("Program"), pl.program ? pathCode(pl.program) : tr("Hidden on this page")],
    [tr("Data folder"), pl.data_dir ? pathCode(pl.data_dir) : tr("Hidden on this page"), folder],
    [tr("Runs as"), svc[0], svc[1]],
    stop ? [tr("Stop and start"), ...stop] : null,
    stop ? [tr("Uninstall"), ["Use ", h("span.nowrap", tr("Settings › Leave › Uninstall")), `. ${leave}`]] : null,
    // rc.26: no "never answers on the internet"; with Access
    // on, node-ui answers browsers on private and local networks only.
    [tr("This page"), tr`It comes from the validator on ${O.this}.`, local ? [tr`Only ${O.this} can open it, unless you turn on `, h("span.nowrap", tr("Settings › Access")), "."] : tr`Other computers on ${O.this}'s private and local networks can open it too, with a one-time link (Settings › Access).`],
  ].filter(Boolean);
  // In Settings, Settings' rows: a title and its lines, no bold values
  // (rc.18); on This computer, the fold's list.
  if (!first) {
    return h("div.card.mt20.wherecard", { id: "where-it-lives" }, label,
      facts.map(([k, ...lines]) => h("div.setrow", h("div", h("b", k), lines.filter(Boolean).map((x) => h("span", typeof x === "string" && !/[.!?]$/.test(x) ? `${x}.` : x))))));
  }
  return h("details.card.wherecard.foldcard", { id: "where-it-lives", "data-key": "wherefold" }, h("summary", h("span.label.m0", tr("Where it lives"))),
    h("dl.kv.where.mt12", facts.map(([k, v, ...more]) => { const m = more.filter(Boolean); return row(k, v, m.length > 1 ? m.map((x) => h("span.way", x)) : m[0] || null); })));
}

// A path that breaks only after a separator, never mid-word
// ("/Users/you/Library/App" then "lication Support").
// whole: each part kept on one line, so "6529-validator" never breaks at
// its hyphen.
// Each part ends at a separator. No lookbehind assertion: WebKit before
// Safari 16.4, as on a Mac that never updated Safari, cannot parse one,
// and a regular expression it cannot parse stops the whole page at
// "Reading this validator's state…" (tools/webkit.test.mjs).
export const pathSplit = (p) => String(p).match(/[^\\/]*[\\/]|[^\\/]+$/g) || [""];
function pathParts(p, whole = false) {
  const out = [];
  pathSplit(p).forEach((part, i) => { if (i) out.push(h("wbr")); out.push(whole ? h("span.nw", part) : part); });
  return out;
}

function pathCode(p) {
  return h("code", pathParts(p));
}


// A machine's place: a country, Tor, or the network its address is in,
// never a bare prefix ("192.0.0.0/16" read as a place).
// One at a public address is said as the fact; that Tor kept this one
// hidden from it is said once, under the list ("public
// and Tor at once?").
const PUBLIC_AT = (t) => /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.test(t) || /^[0-9a-f:]+\/\d+$/i.test(t);
// Where a machine that served the history is (HistorySourceView.location),
// in the Network page's place words (B78, node labels.rs data_center_place:
// "United States · data center · Amazon", "Frankfurt (europe-west3) · data
// center · Google"). The history client says a country by its code, with
// commas ("US, data center, Amazon"; "AWS" before rc.8).
export function sourcePlace(loc) {
  const t = String(loc || "").trim();
  if (PUBLIC_AT(t)) return "at a public address";
  if (/^tor\b/i.test(t)) return "through Tor";
  if (/this machine|local network/i.test(t)) return "on this computer or your local network";
  if (/relay/i.test(t)) return "through a relay";
  if (!t || /unknown/i.test(t)) return "place not known";
  const name = (p) => { const c = /^[A-Z]{2}$/.test(p) ? countryOf(p) : null; return c ? c.name : p; };
  return t.replace(/^in\s+/i, "").split(/\s*,\s*/).map((p, i) => (i === 0 ? name(p) : p === "AWS" ? "Amazon" : p)).join(" · ");
}
// Who it is: one of 6529's built-in Bootstraps (HistorySourceView.built_in,
// the release's own list), a validator whose key names its account, or a
// computer that named none (rc.8: "Computer 1" hid that these are
// 6529's own).
const sourceWho = (m) => (m.built_in ? "6529 Bootstrap" : (m.accounts || []).length ? "A validator" : "A computer");
// One line per machine: "6529 Bootstrap · through Tor", "A validator ·
// Germany · data center · Hetzner · 0x5eed…00ab", its peer ID on hover.
export function sourceLine(m) {
  const acct = (m.accounts || []).map((a) => short(a)).join(" and ");
  return [sourceWho(m), sourcePlace(m.location), acct || null].filter(Boolean).join(" · ");
}

// Who sent the history (D156), in rc.8's words: who, that the
// check means none of them could change it, then a line per machine.
// Sources are shown, never weighed: the check decides (D156). What other
// validators see of this one is the status card's How? (thisVisible).
export function sourcesWords(S, O, src) {
  const n = src.length;
  const b = src.filter((m) => m.built_in).length;
  const who = b === n ? `${n === 1 ? "One" : n} of 6529's Bootstraps sent it.`
    : !b ? (n === 1 ? "One computer sent it." : `${n} computers sent it.`)
      : `${n} computers sent it, ${b === 1 ? "one" : b} of them 6529's Bootstraps.`;
  const checked = /checkpoint|6529 signed/i.test(String(S.status.data.history_sources_note || "")) || !isTest(S);
  // Checked against the agreed day 6529 signed, in the release or its
  // signed release list (D156, protocol::checkpoint).
  const check = checked ? `${O.This} checked it against the agreed day 6529 signed, so ${n === 1 ? "it couldn't" : n === 2 ? "neither could" : "none of them could"} change it.` : "Most of the validators asked served the same history.";
  return `${who} ${check}`;
}
// The heading, the line, the machines as rows of data, and that Tor kept
// this one hidden from one at a public address. No closing line on
// accounts (rc.8 testers: "None of them runs an authorized key" answered
// no question a holder has).
export const SOURCES_HEAD = (O) => tr`Who sent ${O.this} the history`;
export function sourcesList(S, O, src, cls = ".mt12") {
  // Said only where Tor is the way out here (never without Tor on this
  // network).
  const tor = !!S.status && torIsTheWay(S.status);
  const pub = src.filter((m) => PUBLIC_AT(String(m.location || ""))).length;
  return [h(`ul.list.tight.srclist${cls}`, { "data-words": "data", "aria-label": SOURCES_HEAD(O) }, src.map((m) => h("li", { title: m.peer_id }, sourceLine(m)))),
    tor && pub ? h("p.cap.mt8",tr`${O.This} reached ${pub === 1 ? "the one at a public address" : "those at public addresses"} through Tor, so ${pub === 1 ? "it" : "they"} didn't see where ${O.this} is.`) : null];
}

// This computer's headline while the day's state stops its signing, as
// Today says each one; Today holds what to do.
const PROBLEM_HEAD = (O, st) => ({
  elsewhere: [`${O.This} stopped signing.`, "Its key also signed on another computer. Today says what to do."],
  excluded: ["Your identity isn't counted for now.", "One of its keys signed two results for one day. Today says what to do."],
  clock: st.clock && st.clock.health === "OFF" ? [`${O.This}'s clock is off.`, "It won't sign until the clock is right. Today says how to fix it."]
    : [`${O.This} can't check its clock yet.`, "It doesn't sign until it has compared its clock with Ethereum's servers."],
  notcounted: ["Your authorization doesn't count today.", "Today says why, and what to do."],
  offline: ["No internet connection.", `${O.This} signs again once it can reach the internet.`],
  portal: ["This network wants a browser sign-in first.", "Open any web page in a browser to sign in."],
});
// What validators connected to this one can see of it (D158, B74), for
// the status card's How? (on the open card it read as
// "people can tell when I'm home"; node inbound.rs: any connected
// validator can ask).
export function thisVisible(S, O) {
  const st = S.status;
  const keyed = st.role === "SIGNER" || !!(st.keys || []).some((k) => k.granted_for || k.standing === "AUTHORIZED" || k.standing === "AUTHORIZED_LATER");
  if (!keyed) return null;
  return `Validators ${O.this} connects to can tell which identity it signs for and when it's on.${torCarries(st) && st.mode !== "rack" ? " Through Tor, none can see where it is." : ""}`;
}

// Pause is offered for a key that can sign, or to resume (Pause on a computer that signs nothing yet).
function canPause(S) {
  const st = S.status;
  const me = st.keys[0] || null;
  if (st.signing_paused) return true;
  return !!(me && (me.granted_for || listsKey(latestGrant(S), me) || me.standing === "AUTHORIZED_LATER"));
}

// ---------------------------------------------------------------- This PC
// The validator on this machine, from the top bar's machine chip
// (B59: the chip opened How it works). What runs, how it connects, what it
// signs, and where it lives, with pause and the way to leave.
export function thisMachine(S, A) {
  const st = S.status;
  const O = machine(S);
  const d = derive(S);
  const me = st.keys[0] || null;
  const g = latestGrant(S);
  const acct = (g && g.account) || (st.account && st.account.address) || null;
  // The key's own first signature (KeyView.first_signed_day).
  const keyFirst = me && me.first_signed_day != null ? me.first_signed_day : firstSigned(S);
  const e = ethState(S);
  // B119: a bridge named, and off on this network by the holder's choice.
  const tw = torWay(S);
  const tor = tw.use === "OFF" ? "off" : tw.direct ? "off on this network, as you chose" : tw.relays ? "not connected, so peers go through your relays"
    : tw.ready ? (tw.via && tw.via !== "relays" ? `connected by ${bridgeName(tw.via)}` : "connected")
      : tw.lost ? "lost on this network, reconnecting" : tw.offline ? "waiting for an internet connection" : tw.portal ? "waiting for this network's sign-in"
        : tw.blocked ? "blocked on this network" : tw.proxyDown ? "waiting for its proxy, which isn't answering" : tw.trying && tw.trying !== "relays" ? "trying bridges" : "connecting";
  const from = countsFrom(S);
  const paused = st.signing_paused;
  // Today's own headline, so the two never disagree.
  const t = today(S, A);
  const head = t.main && t.main.querySelector ? t.main.querySelector("h1") : null;
  const row = (k, v, sub) => [h("dt", k), h("dd", v, sub ? h("span.sub", sub) : null)];
  const role = roleOf(S);
  // An authorized key that counts from a later day (B76): a Watcher until
  // that day, which the node names (StatusSnapshot.role).
  const later = (st.keys || []).find((k) => k.standing === "AUTHORIZED_LATER" && k.counts_from_day != null);
  // A Signer before it has the history signs nothing yet ("signs each day by itself" on release night).
  const noHistory = !historyHeld(st);
  const firstSig = firstSigned(S);
  // One state for a key that waits for the history, whatever the node
  // calls it ("Signer, getting ready" here, "Watcher
  // until Mon 2 Nov" on the Windows PC, and "Watcher until Sun 1 Nov"
  // beside "first signature Mon 2 Nov or later"): "Getting ready to sign"
  // with its first day; "Watcher until <day>" (B76) only once the history
  // is in.
  const waits = noHistory && firstSig == null && (role.role === "Signer" || !!(later && role.role === "Watcher"));
  // B133: after authorizing, one statement until the first signature, as
  // Today's headline says it ("Authorized. It starts signing tomorrow, Fri
  // 6 Nov."): "Watcher until Fri 6 Nov", the day it starts signing, also
  // while it still gets the history (testers: "it showed me as a
  // validator before and now has changed").
  const watcherUntil = d.state === "authorized" && !!later && firstSig == null && role.role !== "Signer";
  const roleWord = watcherUntil ? `Watcher until ${dayDate(Math.max(later.counts_from_day, firstSignDay(S)))}` : waits ? "Getting ready to sign" : later && role.role === "Watcher" ? `Watcher until ${dayDate(later.counts_from_day)}` : role.words;
  // What the role is, behind its How? (docs/ui-words.md: a status row is a
  // title and a state). Its key still signs the daily status report
  // (reports.rs not_signed_body), so a Watcher doesn't sign "the day's
  // result", never "signs nothing".
  const roleHow = watcherUntil ? (noHistory ? tr("It follows and checks the network and gets its history, but doesn't sign the day's result until its authorization counts.") : tr("It follows and checks the network but doesn't sign the day's result until its authorization counts."))
    : waits ? tr(`It needs the network's history before its first signature, and it downloads and checks it by itself.`)
    : ({
      Signer: "A Signer has a key your wallet authorized. It computes TDH and signs each day.",
      Sentry: "It has no key. It relays for the validator behind it.",
      Bootstrap: "It has no key. New validators start from it and take the network's history from it.",
    }[role.role] || (later ? tr("It follows and checks the network but doesn't sign the day's result until its authorization counts.") : tr("It follows and checks the network but doesn't sign the day's result. It becomes a Signer once a wallet authorizes its key.")));
  // Signing as it is, never a bare "On" beside a Watcher or a blocked
  // Tor.
  const blocked = torStuck(st);
  const signing = paused ? ["Paused", `Since ${st.paused_unix ? whenHere(st.paused_unix) : "you paused it"}.`]
    : me && me.elsewhere ? ["Stopped", "Its key also signed on another computer. Today says what to do."]
    : waits || watcherUntil || (later && role.role === "Watcher") ? ["Not yet", null]
      : role.role !== "Signer" ? [tr("Not yet"), me ? tr("Its key isn't authorized for today.") : tr("It has no key.")]
        : blocked ? ["On, but blocked until Tor gets through", null]
          : ["On", null];
  // The record, where it has one.
  const R = record(S);
  // A row: its title, its state, a line only where the state needs one,
  // and what it means behind its How? (values
  // that were paragraphs).
  // What a row means goes in the card's one fold, a bullet a row
  // (14 Nov: a How? on every row of a list).
  const means = [];
  const srow = (k, v, sub, how) => { if (how) means.push([k, how]); return [h("dt", k), h("dd", v, sub ? h("span.sub", sub) : null)]; };
  // The good news first where there is some.
  const own = d.rec && d.rec.day === st.today ? ownKey(d.rec) : null;
  const signedToday = !!(own && own.outcome === "SIGNED");
  // The headline states the state, the computer's name in the eyebrow
  // ("Mac mini" was a name, not a state).
  // The day's state where it stops the signing comes first, as Today says
  // it and as the node ranks it: above a day signed or paused (LB15: "It
  // signs each day by itself" beside a Signing row that said Stopped; the
  // usual way a copied key is found is both computers signing, then each
  // seeing the other's vote).
  const [h1, lede] = !d.state ? [tr`${O.This} runs the validator.`, null]
    : PROBLEM_HEAD(O, st)[d.state] ? PROBLEM_HEAD(O, st)[d.state]
    : signedToday && !paused ? [tr`${O.This} signed today.`, tr("It signs each day by itself.")]
      : paused ? [tr("Signing is paused."), tr`${O.This} runs the validator but signs nothing until you resume.`]
        : waits ? [tr("Getting ready to sign."), tr`${O.This} runs the validator. Today shows each step.`]
          : later && role.role === "Watcher" ? [tr`${O.This} signs from ${dayDate(later.counts_from_day)}.`, tr`${O.This} runs the validator and checks each day until then.`]
            : blocked && role.role === "Signer" && !torBlockedHere(st) ? [`${torStuckWords(st)}.`, tr`${O.This} can't ${st.tor.ethereum !== false ? "read Ethereum or " : ""}reach other validators until Tor gets through. Today says what to do.`]
            : blocked && role.role === "Signer" ? [tr("Tor is blocked on this network."), tr`${O.This} can't ${st.tor.ethereum !== false ? "read Ethereum or " : ""}reach other validators until Tor gets through. ${tw.bridges ? tr("It is trying bridges by itself.") : tr("Bridges may help.")}`]
              : role.role === "Signer" ? [tr`${O.This} runs the validator.`, tr("It signs each day by itself.")]
                : [tr`${O.This} runs the validator.`, tr("It isn't signing yet.")];
  const v = runningVersion(S);
  const seen = thisVisible(S, O);
  const choice = modeChoice(S, A);
  const mem = memory(S.setup, O);
  // B145: while it gets ready, the step at work and when it last moved, and
  // a restart said as one, here as well as on Today (testers, rc.7: twenty
  // minutes on a fresh-looking start with no word of why).
  const RR = waits && !paused ? readiness(S) : null;
  const atNow = RR ? RR.steps.find((x) => x.state === "now") : null;
  const liveNow = atNow ? liveSteps(S)[atNow.id] : null;
  const nowSub = atNow ? (liveNow || atNow.brief || [atNow.id === "download" && atNow.pct != null ? `${atNow.pct}% downloaded.` : atNow.lean || atNow.detail, atNow.fresh].filter(Boolean).join(" ")) : null;
  // The Power row, once the validator says what it sees (no row before):
  // its state, where the switch is while it's off, why it didn't take, and
  // FileVault on a Mac.
  const awake = awakeOf(S, O);
  const awakeWord = !awake || !awake.power ? null : !awake.on ? tr("Sleeps as this computer is set") : awake.held ? tr("Kept awake while plugged in")
    : awake.battery ? tr("On battery, so it can sleep") : awake.problem ? tr("Not kept awake") : tr("Turning on");
  const awakeSub = !awakeWord ? [] : [!awake.on ? [h("a", { href: "/settings#your-key", "data-nav": "" }, tr("Settings")), " can keep it awake while plugged in."] : null,
    awake.on && awake.problem && !awake.held ? awake.problem : null, awake.filevault ? FILEVAULT : null].filter(Boolean).flatMap((x, i) => (i ? [" ", x] : [x]));
  const status = h("div.card", h("span.label", tr("Status")), h("dl.kv.where",
    // No first signature's day while paused (rc.5): it signs once
    // resumed, which the headline and its Resume say.
    // The first signature as a fact, never "or later" (B92, B100).
    srow(tr("Role"), roleWord, waits && !paused ? `${firstSignShort(S)}.` : null, roleHow),
    // Today's headline where it says something this page's doesn't
    // ("Getting ready to sign" three times).
    head && head.textContent !== h1 ? srow(tr("Today"), head.textContent) : null,
    atNow ? srow(tr("Now"), atNow.title, nowSub) : null,
    // "Running" stayed on the locked and blocked pages; it only ever meant
    // not paused. Today's line says what is happening.
    srow(tr("Signing"), signing[0], signing[1]),
    // rc.27: power and sleep on a Mac or a PC, the switch in Settings, and
    // a Mac that waits for its password after a restart (FileVault).
    awakeWord ? srow(tr("Power"), awakeWord, awakeSub.length ? awakeSub : null,
      "With Keep this computer awake on, the validator keeps it from sleeping while plugged in, so it signs and votes all day. The screen still turns off; a closed laptop still sleeps.") : null,
    firstSig != null && R.total ? srow(tr("Record"), tr`${R.signed} of ${plural(R.total, "day")} signed since ${dayDate(firstSig)}`) : null,
    // A test release on the main network, said once (a
    // test version, the main network and a test network read as three
    // things).
    srow(tr("Version"), testRelease(v) && !isTest(S) ? `${v}, a test release on the main network` : versionWords(v), testRelease(v) && !isTest(S) ? TESTING_WORDS : null),
    // What connected validators can see, behind the row's How? (D158). rc.26: a mode chosen by itself, or one this
    // machine suits, as Welcome says it, with the switch (setup.js
    // modeChoice).
    srow(tr("Where it runs"), `${st.mode === "rack" ? tr("Data center") : "Home"}${torIsTheWay(st) ? ", through Tor" : ""}`,
      [tw.use !== "OFF" ? tr`Tor ${tor}.` : tr`Tor is off, so other validators and servers see ${O.this}'s address.`, choice ? ` ${choice.line}` : null,
        choice && choice.button ? h("span.btns.mt8", choice.button) : null, (choice && choice.confirm) || null], seen || null),
    // rc.27: the machine's memory and its daily peak, Tight's words under
    // it as Welcome's Hardware row has them (setup.js memory); the
    // validator's own peak behind the fold, alone on a Mac.
    mem ? srow(tr("Memory"), mem.peak ? tr`${S.setup.ram_gb} GB, daily peak ${mem.peak}` : `${S.setup.ram_gb} GB`, mem.line,
      mem.peak ? `The most memory in use on ${O.this} today or yesterday${mem.own ? `, ${mem.own} of it the validator's` : ""}.`
        : mem.own ? `The most memory the validator held today or yesterday: ${mem.own}.` : null) : null,
    srow(tr("Network"), st.net.peers ? tr`Connected to ${plural(st.net.peers, "validator")}` : tr("No other validator connected yet")),
    // A state and how fresh it is, never the block number ("a number that means nothing"); how it checks is its How?.
    // Checks failing in a row: never "Up to date" or "catching up" beside
    // them (the CLI's row says so too).
    srow(tr("Ethereum"), e.failing ? tr("Not up to date") : e.state === "done" ? (isTest(S) ? tr("A recorded test history") : tr("Up to date")) : e.right === "behind" ? tr("Behind, catching up") : tr("Not up to date yet"), isTest(S) ? null : ethLine(S, e), isTest(S) ? null : `${O.This} checks the signatures on every Ethereum block, so no server can fake one.`),
    // Its first signature, the date a holder looks for; the authorization's
    // first day is on Keys (two dates). The key's own
    // (rc.26: never an older key's), else from an older node the
    // computer's.
    srow(tr("Key"), me ? keycode(me.key.pubkey) : tr("None yet"), me ? (acct ? `Authorized by ${short(acct)}.${keyFirst != null ? tr` First signed ${dayDate(keyFirst)}.` : ""}` : "Not authorized yet.") : null)),
    means.length ? h("details.why.mt12", { "data-key": "this-means" }, h("summary", tr("What these mean")), h("ul.list.tight.mt8.checkmeans", means.map(([k, t]) => h("li", h("b", `${k}. `), t)))) : null,
    // B145: a restart during the join, under the rows.
    RR ? restartNotice(S) : null);
  // D156: the machines that served the history this machine took from the
  // network, where each is and the account that runs it where known, as a
  // closed fold under the status. For
  // transparency only: the history was checked against the checkpoint.
  const src = st.data.history_sources || [];
  const served = src.length ? h("details.card.mt20.servedcard.foldcard", { "data-key": "servedfold" }, h("summary", h("span.label.m0", SOURCES_HEAD(O))),
    h("p.small.mt12", sourcesWords(S, O, src)), sourcesList(S, O, src)) : null;
  // Pause only for a key that can sign (Pause on
  // a computer that signs nothing yet); one name for stopping the keys.
  const controls = h("div.card.mt20", h("span.label", tr("Controls")),
    h("div.btns", blocked ? btn(tr("Add bridges"), { href: "/settings#bridges", cls: "btn-sm btn-ghost" }) : null,
      // Resume is the page's one action while paused, under its headline.
      canPause(S) && !paused ? btn("Pause signing", { cls: "btn-sm btn-ghost", icon: "pause", on: () => A.control({ command: "pause_signing" }, "Signing is paused. Resume any time from here.") }) : null,
      h("a.btn.btn-sm.btn-quiet", { href: "/leave", "data-nav": "" }, tr("Stop your keys or uninstall"))));
  // While paused, Resume under the headline: the one action (rc.5;
  // views.js holderStep).
  const main = mainOf(page([h("span.label", O.This), O.device !== O.This ? h("span.tag", O.device) : null], h1, lede, paused ? h("div.btns.mt20", { "data-answer": "" }, resumeButton(A)) : null),
    // The controls under the status, above the history's sources
    // (Pause sat at the very bottom).
    h("section.split", h("div", status, controls, served), h("aside", whereCard(S, O, true))));
  return { top: { on: "" }, main, tab: "", title: O.This };
}

// ---------------------------------------------------------------- Update (§5.12)
// The Upgrade section of docs/install/macos.md, for a Mac whose validator
// is a system service set up in Terminal: the archive, not the app; its
// copy and link; kickstart -k restarts the daemon on the new program.
export const MAC_SERVICE_STEPS = [
  "Download the Mac archive for this Mac's chip, the .tar.gz file, not the app.",
  "In Terminal, unpack it, copy it and link it as the Upgrade section of docs/install/macos.md in the archive shows.",
  "Run sudo launchctl kickstart -k system/io.6529.validator. It restarts the validator service on the new version.",
];
// What the newest signed release list this validator holds says to it
// (StatusSnapshot.update): available, urgent, this release unsafe, the
// latest already, or a check that didn't work. The node installs nothing
// itself (P36): Update now and automatic updates download, the app and the
// updater install. A build without the check (update null) keeps the page
// it had: the horizon only.
export function update(S, A) {
  const st = S.status;
  const O = machine(S);
  const last = store("validator.release");
  const image = updateView(S)?.install === "appimage";
  const done = last && last !== st.release && !image;
  if (!last || image && last !== st.release) store("validator.release", st.release);
  // Whole sentences per system, and a server's own words (
  // "open the download and press Install." to a rack, starting lowercase).
  // A Mac set up in Terminal as a system service (B81): the app's steps
  // don't restart that setup's program, which runs from
  // /usr/local/6529-validator under launchd; docs/install/macos.md,
  // Upgrade, installs and restarts it.
  // The system first, then the mode (UI-03: a Windows server in a data
  // center was told to install a Linux package): Windows and a Mac install
  // the same way in any mode.
  const how = image ? ["For a manual update, download the new AppImage and check it.", "Allow it to run as a program.", "Between votes, stop the old validator and open the new AppImage."]
    : macService(S, O) ? MAC_SERVICE_STEPS
    : O.rack && O.os !== "win" && O.os !== "mac" ? tr("Install the new package over this one, the way this server got the first; it keeps the key, the authorization and the history.")
    // A Mac's three steps, in order (crates/app). 1. The app quit first:
    // opening the app while an old copy runs only brings that copy forward
    // (sys/macos.rs single_instance), and Quit app leaves the LaunchAgent's
    // validator signing. 2. Replacing the bundle leaves that validator
    // running on the old version: it read what it needs from the bundle as
    // it started, and its data is in Application Support. 3. The new app's
    // start restarts the agent on the new program when its version differs
    // from the one in run/app-version (prepare, restart_after_update): the
    // agent's file doesn't change, since an update keeps the app's path.
    : O.os === "mac" ? [tr("Choose Quit for an update, in the menu of the 6529 Validator logo in the menu bar, or in the 6529 Validator menu at the top of the screen. It stops the validator until the new version opens, for 12 hours at most."), tr("Open the download and drag the app to Applications, replacing the old one."), tr("Open 6529 Validator. It starts the validator service on the new version.")]
      : { win: "Open the download and follow the installer. It replaces this version and keeps everything.", pi: "Install the new package over this one with apt; it keeps everything.", linux: "Install the new package over this one; it keeps everything." }[O.os] || tr("Install it over this one; it keeps everything.");
  const sheet = done
    ? h("div.sheet", h("span.mark.ok", icon("checkc"), tr("Updated")), h("h1.h1", tr`Now on ${runningVersion(S)}.`), h("p.lede.lede-s", tr("The validator kept your key, your authorization and your history. You don't need to do anything else.")),
      h("ul.list.mt16.mb24", h("li", icon("checkc", "g ok"), h("span", tr("Restarted and caught up."))), h("li", icon("checkc", "g ok"), h("span", tr("Your key and its signing record were kept.")))),
      btn(tr("Back to Today"), { href: "/", arrow: true, on: () => store("validator.release", st.release) }),
      goBack(S, "mt16"))
    : null;
  if (sheet) return { top: { on: "" }, main: h("main#main", { tabindex: "-1" }, h("div.sheetwrap", sheet)), tab: "settings", title: tr("Updates") };
  if (updateView(S)) return updateChecked(S, A, O, how);
  // No release check in this build (update null): top aligned like every
  // page; a test network reads no Ethereum. No
  // horizon date (rc.25).
  const by = updateBy(S);
  const ver = runningVersion(S);
  // Ledes of 20 words (docs/ui-words.md).
  const main = mainOf(page(h("span.label", tr("Updates")), tr("No update yet."), by == null ? "A test network reads a recorded history, not Ethereum, so this version doesn't run out here." : tr`6529 publishes the next release on ${"6529.io/validator"}. Install it once it's out.`),
    h("section.split", h("div", h("div.card",
      h("span.label", tr("No automatic updates")),
      h("p.small", tr`Nobody else, 6529 included, can change the program on your computer. ${signsNoMore(S) ? tr`${ver} no longer reads Ethereum, so it makes no daily signatures until you install the next release.` : tr`Until you install the next release it keeps signing on ${ver}.`}`),
      h("hr.rule"), h("span.label", tr("When it's out")), howSteps(how, ""),
      // The check a holder can do, or none (
      // a fingerprint check needs a terminal).
      h("p.cap.mt8", osCheck(O, "6529.io/validator")))),
      h("aside", h("div.card", h("span.label", tr("This validator")), by == null ? h("dl.kv", { "data-words": "data" }, h("dt", tr("Version")), h("dd", ver), h("dt", tr("Reads")), h("dd", tr("a recorded test history")))
        : h("dl.kv", { "data-words": "data" }, h("dt", tr("Version")), h("dd", ver))))));
  // No crumb: the eyebrow names the page (a label after the
  // nav that read as a disabled tab).
  return { top: { on: "" }, main, tab: "settings", title: tr("Updates") };
}

// Settings › About › Release notes (notes.js).
export function releases(S) {
  const { lede, body } = releasesParts(S, runningVersion(S));
  const main = mainOf(page(h("span.label", tr("Settings · About")), tr("Release notes"), lede), body);
  return { top: { on: "settings" }, main, tab: "settings", title: tr("Release notes") };
}
const sizeOf = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1e3 ? `${Math.round(n / 1e3)} KB` : plural(n, "byte"));
// A SHA-256 in groups of eight, to compare by eye; a line breaks only
// between groups, and Copy gives it whole.
function shaOf(hex) {
  const out = [];
  (String(hex || "").toLowerCase().match(/.{1,8}/g) || []).forEach((g, i) => { if (i) out.push(h("wbr")); out.push(h("span", g)); });
  return h("code.sha", out);
}
function fileRow(f) {
  const copy = h("button.copy", { type: "button", "aria-label": tr`Copy the SHA-256 of ${f.name}`, onclick: async (e) => { const b = e.currentTarget; const ok = await copyText(f.sha256); b.lastChild.textContent = ok ? tr("Copied") : tr("Select and copy"); } }, icon("copy", ""), h("span", tr("Copy")));
  return h("li", h("div.fname", h("b", f.name), h("span.cap", sizeOf(f.size))), copy, shaOf(f.sha256));
}
// The files a holder on this system downloads (the app, or the package),
// chosen by the system first (UI-03: a Windows server in a data center was
// given the .deb files): Windows takes the .msi and a Mac the app in any
// mode; a Linux server in a data center the .deb for either chip.
export function filesFor(O, files, svc = false) {
  const re = svc ? /apple-darwin\.tar\.gz$/ : { mac: /\.dmg$/, win: /\.msi$/, pi: /_arm64\.deb$/, linux: O.rack ? /\.deb$/ : /_amd64\.deb$|\.AppImage$/ }[O.os] || (O.rack ? /\.deb$/ : null);
  return re ? files.filter((f) => re.test(f.name)) : [];
}
// How to see a download's SHA-256 here: [where, command], by system first
// (UI-03). A Linux server's download is in the folder it was fetched to.
export function hashHow(O, name) {
  if (O.os === "mac") return [tr("In Terminal:"), `shasum -a 256 ~/Downloads/${name}`];
  if (O.os === "win") return ["In PowerShell:", `certutil -hashfile $HOME\\Downloads\\${name} SHA256`];
  return [tr("In a terminal:"), `sha256sum ${O.rack ? "" : "~/Downloads/"}${name}`];
}
// How to install the next release: a sentence, or steps in order (a Mac's).
function howSteps(how, cls) {
  return Array.isArray(how) ? h(`ol.plainsteps.numbered.small${cls}`, how.map((s) => h("li", s))) : h(`p.small${cls}`, how);
}

// The check of a download a holder's system does by itself, or none.
// macOS's check names 6529 only for a notarized build, and a build before
// notarization is signed ad hoc (installers.py), so the page claims no check
// there. A .deb or AppImage carries no signature of
// 6529's (installers.py writes none; release-signed.yml signs SHA256SUMS,
// not the packages), so on Linux the check is the holder's: the file's
// SHA-256 against the signed release list's, the fold below when the page
// shows it, else the download page's list (UI-02).
export function osCheck(O, site, below = false) {
  return O.os === "mac" ? tr`Download it only from ${site}.`
    : O.os === "win" ? tr`Windows checks the installer's signature when you open it. Download it only from ${site}.`
      : tr`Download it only from ${site}. ${O.os === "linux" || O.os === "pi" ? "Linux doesn't check" : "Nothing checks"} who made the package, so ${below ? "check the download below" : tr`compare its SHA-256 with the one ${site} lists`} before you install it.`;
}

// ---------------------------------------------------------------- Update now
// The holder's "Update now" (docs/releases-feed.md section 8,
// node_api::install; 2026-11-06): the validator downloads this
// computer's file of the newest release (through Tor at home) and checks
// it against 6529's signed release list; the app installs it on Install,
// and never by itself. A .deb is installed with the one command shown.
// 6529.io stays the manual route beside it.
const readyDl = (u) => !!(u && u.download && u.download.state === "READY" && u.install_file && u.download.name === u.install_file.name);

// The vote due soon or under way, as the app's update.rs vote_due reads
// the status (the two say the same; tools/updatenow.test.mjs runs the
// app's cases): a signer, not paused, 15 minutes before midnight UTC, or
// less than two hours into the day with this computer's vote not out
// (every one of its keys sent or passed over; no record yet: not out).
export function voteDueSoon(st) {
  if (!st || st.signing_paused || st.role !== "SIGNER") return false;
  const now = st.now_unix, today = st.today;
  if (now == null || today == null) return false;
  if ((today + 1) * DAY - Math.min(now, (today + 1) * DAY) <= 15 * 60) return true;
  if (now >= today * DAY + 2 * 3600) return false;
  const mine = (st.keys || []).map((k) => k && k.key && k.key.key_id).filter(Boolean);
  const rec = (st.cycles || []).find((c) => c.day === today);
  if (!rec) return true;
  const outcomes = (rec.keys || []).filter((k) => mine.includes(k.key_id));
  if (!outcomes.length) return ["OPEN", "CLOSED", "COMPUTING", "SIGNED"].includes(rec.state);
  return !outcomes.every((k) => k.published_unix != null || k.outcome === "NOT_SIGNED");
}

// Go back to the release the app kept from before its last update (the
// app's word; crates/app update.rs Kept), on this computer's app only.
function goBack(S, cls) {
  // Only to the release the validator allows (UpdateView.go_back: the
  // signed list still names it, not unsafe, not below its minimum, on the
  // chain of the day), and never to the newest release itself (kept after
  // going back from it): Update offers that one. Windows, across a version
  // drop: the automatic updater goes back, holding both installers
  // (UpdateView.go_back_by_updater), whether or not the app kept one.
  // Otherwise, across a drop (go_back_drop), it shows off with the node's
  // line (go_back_blocked: when it opens, or how to go back by hand).
  const u = updateView(S);
  const byUpdater = !!(u && u.go_back_by_updater && u.go_back);
  const prev = byUpdater || (u && u.go_back && u.go_back_drop) ? u.go_back : S.appUpd && S.appUpd.previous;
  // The result of a Go back asked through the app (the updater's line,
  // also on Today), on this page too.
  const last = u && u.auto && u.auto.last && u.auto.last.asked ? u.auto.last.line : null;
  const result = last ? h("p.small.quietline.mt8", icon("info", "g dim"), h("span", last)) : null;
  // The updater was asked (the app's Told.asked_back): it goes back at its
  // next run, so the line shows until the updater has run since.
  const ran = u && u.auto ? u.auto.updater_ran_unix : null;
  const askedAt = S.appUpd && S.appUpd.asked_at;
  const asked = appTalks(S) && S.appUpd && S.appUpd.asked_back && !(ran != null && askedAt != null && ran > askedAt);
  if (asked) return h(`div.${cls}`, h("p.small.quietline.mt8", icon("info", "g dim"), h("span", S.appUpd.asked_back)));
  // Why the last Go back didn't go back (the app's Told.back_error), under
  // its button, whether or not a newer download waits; alone where no Go
  // back is offered now (no release kept any more).
  const failed = appTalks(S) && S.appUpd && S.appUpd.back_error;
  const line = failed ? h("p.small.quietline.mt8", icon("info", "g dim"), h("span", failed)) : null;
  if (!appTalks(S) || !prev || !u || u.go_back !== prev || prev === runningVersion(S) || u.latest === prev || (S.appUpd && S.appUpd.installing)) return (line || result) && h(`div.${cls}`, line, result);
  // A release from before automatic updates refuses config.toml's
  // `[update] auto = false`: the node says why Go back waits
  // (UpdateView.go_back_blocked), and the app refuses with the same words.
  const off = u.go_back_blocked || null;
  return h(`div.${cls}`, btn(tr`Go back to ${prev}`, { cls: "btn-sm btn-ghost", disabled: !!off || null, on: () => tellApp("update-rollback") }),
    line, result,
    // The updater refuses a release the holder went back from.
    // A release before automatic updates takes the updater out once it runs
    // (the updater stops for good under it): from then on, by hand.
    h("p.cap.mt4", off || (byUpdater
      ? tr`The updater goes back to ${prev} within 15 minutes, and the app closes and opens again. Your key, authorization and history stay. Settings you changed since the update go back to how they were. Automatic updates don't install ${runningVersion(S)} again.`
      : tr`Installs ${prev} again, the way this update came. It keeps your key, your authorization and your history.${!u.auto ? "" : olderThanAuto(prev) ? ` ${prev} came before automatic updates: once it runs, you install each update yourself.` : ` Automatic updates don't install ${runningVersion(S)} again.`}`)));
}
// Whether `v` comes before 0.1.0-rc.14, the first release with automatic
// updates (validator update.rs FIRST_AUTO).
const AUTO_FIRST = [0, 1, 0, 14];
function olderThanAuto(v) {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$/.exec(String(v || ""));
  if (!m) return false;
  const n = [Number(m[1]), Number(m[2]), Number(m[3]), m[4] == null ? Infinity : Number(m[4])];
  for (let i = 0; i < 4; i++) if (n[i] !== AUTO_FIRST[i]) return n[i] < AUTO_FIRST[i];
  return false;
}

// In minutes, when the next day's vote starts within the quarter hour (at
// midnight UTC; it goes out once Ethereum's block is final, about 20
// minutes later).
function voteWords(st) {
  const left = (st.today + 1) * DAY - st.now_unix;
  return left > 0 && left <= 15 * 60 ? tr`The day's vote starts in about ${plural(Math.max(1, Math.round(left / 60)), "minute")}.` : tr("Today's vote is under way.");
}

// How far a running download is (DownloadView): "42 MB of 94 MB, about 9
// minutes left", without the time while the node has no estimate (its
// first 30 seconds of data, or no data coming); null before the first
// bytes. The CLI's words (node-api DownloadView::progress_words).
export function dlProgress(dl, now) {
  if (!dl || dl.state !== "DOWNLOADING" || !dl.done_bytes || !dl.size) return null;
  const mb = (n) => (n >= 1e6 ? `${Math.round(n / 1e6)} MB` : `${(n / 1e6).toFixed(1)} MB`);
  const of = `${mb(Math.min(dl.done_bytes, dl.size))} of ${mb(dl.size)}`;
  if (dl.eta_unix == null) return of;
  const s = Math.max(0, dl.eta_unix - now);
  return `${of}, ${s < 90 ? "about a minute left" : s < 90 * 60 ? `about ${Math.round(s / 60)} minutes left` : `about ${Math.round(s / 3600)} hours left`}`;
}

function updateNow(S, A, O, u, latest, unsafe, site) {
  const f = u.install_file, dl = u.download, st = S.status;
  const app = appTalks(S);
  const told = S.appUpd || {};
  const ext = { target: "_blank", rel: "noopener noreferrer" };
  const manual = h("a.more.mt12", { href: u.download_url, ...ext }, h("span", tr`Get it on ${site}`), icon("out", ""));
  const go = (command) => A && A.control({ command }, null);
  const image = u.install === "appimage";
  if (image && !autoInstalls(S) && (!dl || dl.state === "FAILED")) {
    return [dl ? h("p.small.mt8", `The download failed. ${sentence(dl.error || "Try the download page")}`) : null, manual];
  }
  // 6529.io no longer offers this release's files (HTTP 404): it serves the
  // newest release's only, so a newer one is out than this validator's list
  // says (a tester's list held while Tor couldn't reach 6529.io). Never a
  // broken update: check again, or get the newest from the site.
  if (dl && dl.state === "FAILED" && dl.superseded) {
    const checking = !!S.updChecking;
    return [h("div.btns.mt22", btn(checking ? tr("Checking…") : tr("Check again"), { cls: "btn-primary", disabled: checking, busy: checking, on: () => checkNow(S, A) })),
      h("p.small.quietline.mt8", icon("info", "g dim"), h("span", tr`A newer release than ${latest} is out. ${site} offers only the newest release's files. Check again to see it, or get it from ${site}.`)),
      h("a.more.mt12", { href: u.download_url, ...ext }, h("span", tr`Get the newest on ${site}`), icon("out", ""))];
  }
  if (!dl || dl.state === "FAILED") {
    // Secondary while the updater refuses this release (it went back from
    // it, or it didn't install): nothing pushes it.
    // Not where the page asks to install it (urgent, or a deadline).
    // Installed again by hand: Update now is the way to start updates
    // again, so it stays the main button.
    const held = autoInstalls(S) && !!autoRefused(S) && autoRefused(S) !== "REINSTALLED" && !urgentUpdate(S) && !deadlineNeeds(S);
    // The automatic updates line above gives this failure's reason already
    // (rc.26, AutoView.last_error): said once.
    const said = !!dl && !!u.auto && u.auto.state === "WAITING" && !!u.auto.last_error && u.auto.last_error === dl.error;
    return [h("div.btns.mt22", btn(dl ? tr("Try again") : image ? "Download now" : tr("Update now"), { cls: unsafe || held ? "btn-ghost" : "btn-primary", on: () => go("download_update") })),
      said ? null : dl ? h("p.small.quietline.mt8", icon("info", "g dim"), h("span", tr`Not downloaded: ${dl.error || "it didn't finish"}.`))
        : h("p.cap.mt8", image ? `Downloads ${sizeOf(f.size)}. Keep the validator running until the AppImage is ready.` : autoNextStep(S) ? tr`Downloads ${sizeOf(f.size)} now, so you can install it at once.` : tr`Downloads ${sizeOf(f.size)}. You choose when it installs.`),
      manual];
  }
  // Cancel or Remove the download don't stop a release that installs by
  // itself: said under them.
  const again = autoNextStep(S) ? h("p.cap.mt4.autoagain", AUTO_AGAIN) : null;
  // How far it is, and the time left once the node can tell; a stop
  // resumes where it was (docs/releases-feed.md section 8.2).
  if (dl.state === "DOWNLOADING") {
    const far = dlProgress(dl, st ? st.now_unix : 0);
    return [h("div.btns.mt22", btn(tr("Downloading…"), { cls: "btn-primary", disabled: true, busy: true }), btn(tr("Cancel"), { cls: "btn-ghost", on: () => go("cancel_download") })),
      far ? h("div", { role: "progressbar", "aria-label": "Update download", "aria-valuenow": Math.min(100, Math.round(100 * dl.done_bytes / dl.size)), "aria-valuetext": far }, bar((100 * dl.done_bytes) / dl.size, "mt12")) : null,
      h("p.cap.mt8", tr`Downloading ${dl.version}${far ? `: ${far}` : ""}. The validator keeps working.`), again];
  }
  // Checked and ready (the known issues are beside the notes): how it
  // installs here.
  const remove = [btn(tr("Remove the download"), { cls: "btn-sm btn-ghost", on: () => go("cancel_download") })];
  if (image) {
    const note = autoInstalls(S)
      ? "Keep the validator running until it replaces the AppImage."
      : autoBlocked(S) ? null : "Turn on both update settings to use this download, or get the AppImage from the download page.";
    return [note ? h("p.small.mt16", note) : null, h("div.btns.mt12", remove), again, manual];
  }
  if (u.install === "deb") {
    return [h("p.small.mt16", autoNextStep(S) ? tr("To install it now, run this in a terminal:") : tr("To install it, run this in a terminal:")),
      // --reinstall: up to rc.19 every package said version 0.1.0, and apt
      // skips a version it thinks it has. Since rc.20 each says its own
      // (installers.py deb_version); --reinstall stays for a release
      // installed again.
      cmdline(null, `sudo apt install --reinstall ${shellWord(dl.path || dl.name)}`), h("div.btns.mt12", remove), again];
  }
  if (!app) {
    return [h("p.small.mt16", autoNextStep(S) ? tr("Open the 6529 Validator app on this computer to install it now.") : tr("Open the 6529 Validator app on this computer to install it.")), h("div.btns.mt12", remove), again];
  }
  if (told.installing) {
    return [h("div.btns.mt22", btn(tr("Installing…"), { cls: "btn-primary", disabled: true, busy: true })),
      h("p.cap.mt8", O.os === "win" ? tr("Windows asks for permission, then the installer opens.") : tr("Checking the new app. This app then closes and opens again on it."))];
  }
  // Windows: Setup.exe is open (the app's word); its own window finishes
  // the update, and closes this app.
  // Setup.exe asked for a restart (3010): until Windows restarts, the
  // release before keeps running (a held validator.exe stays in place).
  if (told.restart) {
    return [h("p.small.mt16", h("b", tr("Restart Windows to finish the update.")), tr(" Until then the release before keeps running."))];
  }
  if (told.opened) {
    return [h("p.small.mt16", h("b", tr("The installer is open.")), tr(" Follow its steps. It closes this app and opens the new version."))];
  }
  // A Mac account that can't replace the app (BLOCKED): Install now opens
  // the download in Finder instead (app sys/macos.rs install_dmg).
  const how = O.os === "win" ? tr("Windows asks for permission, then the installer opens.")
    // Only where Install now opens Finder (app sys/macos.rs install_dmg):
    // an account that can't replace the app, or an app on another disk.
    // The lines' starts are validator updater/macos.rs blocked_line and
    // other_disk_line.
    : u.auto && u.auto.state === "BLOCKED" && /^(This Mac account can't replace |6529 Validator is on a different disk )/.test(u.auto.blocked || "") ? tr("The download opens in Finder. Choose 6529 Validator › Quit for an update, then drag the app over 6529 Validator where it is now.")
      : "The app reopens on the new version; the validator stops for a minute.";
  const soon = voteDueSoon(st);
  const btns = told.waiting_vote
    ? [btn(tr("Install now"), { cls: "btn-ghost", on: () => tellApp("update-install") }), btn(tr("Don't wait"), { cls: "btn-ghost", on: () => tellApp("update-cancel-wait") })]
    : [btn(tr("Install now"), { cls: "btn-primary", on: () => tellApp("update-install") }),
      soon ? btn(tr("Install after today's vote"), { cls: "btn-ghost", on: () => tellApp("update-after-vote") }) : null];
  return [
    told.waiting_vote ? h("p.small.mt16", h("b", tr("Installs once today's vote is out.")), ` ${voteDueSoon(st) ? voteWords(st) : ""}`) : soon ? h("p.small.mt16", voteWords(st)) : null,
    h("div.btns.mt22", btns), h("p.cap.mt8", how),
    told.error ? h("p.small.quietline.mt8", icon("info", "g dim"), h("span", told.error)) : null,
    told.waiting_vote || soon ? null : [h("div.btns.mt12", remove), again]];
}

// "Check now": the node fetches the signed list (CheckUpdates; through Tor
// it can take a minute or two) and answers with its view.
async function checkNow(S, A) {
  if (!A || S.updChecking) return;
  S.updChecking = true;
  A.rerender();
  const r = await A.control({ command: "check_updates" }, null);
  S.updChecking = false;
  const v = r && r.update;
  if (v && S.status) S.status.update = v;
  // What it found, said once; a check that didn't work shows on the page
  // itself, quietly ("Didn't work, just now").
  if (v && !v.error && v.latest) {
    A.flash(tr`Checked just now. ${v.unsafe_reason ? tr`${v.current} is listed as unsafe` : !v.newer ? tr("You're on the newest release") : v.severity === "urgent" ? tr`${v.latest} is an urgent update` : tr`${v.latest} is available`}.`);
  } else A.rerender();
}

// What automatic updates do next here (UpdateView.auto), in one line: when
// the download starts, in the holder's time; that it is under way; what
// the install waits for; that it is installing; or what stops it. With the
// switch off, where to turn it on. Nothing while the check is off (its own
// card says so), or with nothing to say. Update now stays beside it, to
// install at once. `A` and `O`, the page's actions and words for this
// machine, for the one button it may offer (Connect without Tor).
export function autoNext(S, u, now, A, O) {
  const a = u && u.auto;
  const quiet = (text) => h("p.small.quietline.mt16.autonext", icon("info", "g dim"), h("span", text));
  if (imageRestart(u)) return null; // The headline says to reopen the AppImage.
  if (u?.install === "appimage" && a?.state === "BLOCKED" && a.blocked) {
    return h("p.small.quietline.mt16.autonext", icon("alert", "g you"), h("span", a.blocked));
  }
  if (!a || !u.check) return null;
  // Off while Windows' restart is still to come: Windows finishes it all
  // the same.
  // The headline says it.
  if (offRestart(S)) return null;
  if (!a.on) return quiet([tr("Automatic updates are off ("), h("a", { href: "/settings#update-auto", "data-nav": "" }, tr("Settings")), ")."]);
  // rc.26: the app on this Mac couldn't set up the updater: its words, in
  // the node's line's place, while it tries again (views.js
  // appUpdaterFailed). The node's own "Open the 6529 Validator app" would
  // say to open what is open.
  const appSays = appUpdaterFailed(S);
  if (appSays) return h("p.small.quietline.mt16.autonext", icon("alert", "g you"), h("span", appSays));
  const v = u.latest;
  // rc.26: the last automatic download didn't work (AutoView.last_error):
  // why, in the download's words, and the next try. Tor blocked on this
  // network: the way past it, Connect without Tor on this network, with
  // its question first, as Today offers it.
  if (a.state === "WAITING" && a.last_error) return autoFailed(S, a, now, A, O);
  if (a.state === "WAITING") return quiet(a.download_at != null ? tr`This validator downloads ${v} by itself at about ${hereFrom(a.download_at, now)}.` : tr`This validator downloads ${v} by itself within 30 minutes, or after the day's vote if the vote is near.`);
  if (a.state === "DOWNLOADING") return quiet(tr`This validator is downloading ${v} by itself.`);
  if (a.state === "READY") return quiet(a.vote_check && a.vote_check.version === u.current ? installWaitWords(a.vote_check, now) : autoWaits(a.waiting_for));
  // INSTALLING: the page's headline says it (the updater's own sentence,
  // when it has one), unless an unsafe release's headline comes first.
  // With nothing newer and no sentence, the release just installed runs
  // and the updater watches it.
  if (a.state === "INSTALLING") {
    // The headline says it, for an unsafe release too.
    if (a.waiting_for) return null;
    if (!u.newer) return quiet(tr`This validator checks that ${u.current} runs properly. The check takes up to 10 minutes.`);
    return u.unsafe_reason ? quiet(tr`This validator is installing ${v} now, and then restarts on it.`) : null;
  }
  if (a.state === "BLOCKED") return h("p.small.quietline.mt16.autonext", icon("alert", "g you"), h("span", a.blocked || tr("This validator can't install updates by itself here.")));
  // A newer release with nothing scheduled: one the updater went back
  // from or couldn't install, which it doesn't try again while the list
  // offers that same file, or one the holder went back from by hand.
  // The release installed by itself, while it runs: the vote that checks
  // it, and about when.
  const check = a.vote_check;
  if (a.state === "IDLE" && !u.newer && check && check.version === u.current) return quiet(voteCheckWords(check, now));
  if (a.state === "IDLE" && u.newer && v) {
    // Why, for as long as it doesn't (views.js autoRefused).
    const why = autoRefused(S);
    // Went back: no step, the next release installs by itself. An urgent
    // release's lede says it already. Once this release no longer signs
    // (its deadline passed) or is listed unsafe, the step is to install
    // it, by hand.
    if (why === "ROLLED_BACK" && autoWentBack(S)) return u.severity === "urgent" ? null : quiet(wentBackWords(S));
    // Listed unsafe itself: the headline says it, in the list's words.
    if (u.latest_unsafe) return null;
    return quiet(why === "ROLLED_BACK" ? tr`This validator went back from ${v}, so it doesn't install it by itself. Update now installs it by hand.`
      : why === "FAILED" ? tr`${v} didn't install here, so this validator doesn't try it again by itself.`
        : why === "BY_HAND" ? tr`You went back from ${v}, so it doesn't install by itself. Update now installs it by hand.`
          // The release that runs was installed again by hand (node-api
          // reinstalled_words): one by hand starts them again.
          : why === "REINSTALLED" ? tr`6529 Validator was installed again by hand here, so ${v} doesn't install by itself. Update now installs it, and then updates install by themselves again.`
          : !u.install_file ? tr`6529's list has no file of ${v} for this computer, so it doesn't install by itself.`
            : tr`${v} doesn't install by itself here. Update now installs it by hand.`);
  }
  return null;
}

// What the Update page says while an automatic download waits for its next
// try after one that didn't work (the CLI's words too, crates/validator
// update.rs auto_line): "The last download didn't work: <why>. Next try
// about 15:40." With Tor blocked on this network, and a node that can
// connect without it here, that offer under it.
export function autoFailed(S, a, now, A, O) {
  const why = String(a.last_error).trim().replace(/\.$/, "");
  const next = a.download_at != null ? `Next try about ${hereFrom(a.download_at, now)}.` : "It tries again within two hours.";
  const line = h("p.small.quietline.mt16.autonext", icon("info", "g dim"), h("span", tr`The last download didn't work: ${why}. ${next}`));
  const st = S.status;
  if (!A || !O || !torBlockedHere(st) || !torWay(S).canDirect) return line;
  const [ask, confirm] = directAsk(S, A, O);
  return [line, h("p.cap.mt8.autotor", `${torStuckWords(st)}.`), ask, confirm];
}

function updateChecked(S, A, O, how) {
  const st = S.status;
  const u = updateView(S);
  const now = S.now ? S.now() : st.now_unix;
  const cur = runningVersion(S);
  const latest = u.latest || null;
  const newer = !!(u.newer && latest);
  const unsafe = !!u.unsafe_reason;
  const urgent = newer && u.severity === "urgent";
  const known = u.state !== "UNKNOWN" && !!latest;
  const site = downloadPage(u);
  const dl = deadline(S);
  const due = updateDue(S);
  const day = due ? dayDate(dueDay(S)) : "";
  const checked = u.checked_unix != null ? ago(u.checked_unix, now) : null;
  // The last try didn't reach a list it believes (quiet: never an alert).
  const failed = !!u.error && (u.checked_unix == null || (u.attempted_unix != null && u.attempted_unix > u.checked_unix));
  const peers = u.source === "peers";
  let h1, lede, tag = null;
  // The fix installing by itself: the step is done for the holder.
  const installing = autoInstalls(S) && u.auto.state === "INSTALLING";
  // Installing the newer release itself: not going back from it, nor
  // checking the release before.
  const fixing = newer && installing && !autoBusyElse(S);
  if (unsafe && fixing) {
    tag = h("span.tag.urgent", tr("Unsafe"));
    h1 = tr`${cur} is listed as unsafe.`;
    // Installing, or installed with Windows' restart to come.
    // A release that can sign wrong: Pause first (updateStep), then the rest.
    lede = `${signsWrong(S) && !(st && st.signing_paused) ? updateStep(S) : autoSays(S)} ${sentence(u.unsafe_reason)}`;
  } else if (unsafe) {
    tag = h("span.tag.urgent", tr("Unsafe"));
    h1 = tr`${cur} is listed as unsafe.`;
    // "unsafe, yet it keeps going: should I pause?": a holder can't judge the reason, so the page says what to do.
    // One instruction, the same on Today's strip and History, and why pausing is safe.
    // What to do and why it is safe, in the order a holder acts ("the unsafe version keeps going while I'm away").
    // The step first, then why, behind the How? beside
    // Pause ("who pauses it if I'm away?" came after the threat).
    // The strip's step (views.js updateStep), so
    // a paused validator isn't told to press Pause.
    // rc.10: pause only where the release can sign wrong (views.js
    // signsWrong), its reason beside the button; otherwise the step to
    // update, then what's wrong, in the lede.
    lede = signsWrong(S) ? (newer ? tr`${updateStep(S)} A paused day is never a fault.` : tr`Press Pause signing now. Check ${site} for a fixed release, and install it once it's out.`)
      : `${newer ? updateStep(S) : tr`Check ${site} for a fixed release, and install it once it's out.`} ${sentence(u.unsafe_reason)}`;
  } else if (imageRestart(u)) {
    if (urgent) tag = h("span.tag.urgent", tr("Urgent"));
    h1 = imageRestart(u);
    lede = `Until then this validator runs ${cur}.${u.reason ? ` ${sentence(u.reason)}` : ""}`;
  } else if (offRestart(S) && offRestart(S).installed) {
    // Turned off while Windows' restart is still to come: installed, and
    // Windows finishes it all the same. Nothing to install.
    h1 = tr`${offRestart(S).installed} is installed.`;
    lede = tr`Restart Windows to finish installing it. Until then ${cur} keeps running.`;
  } else if (offRestart(S) && offRestart(S).back) {
    // Turned off while Windows waits to go back: it goes back all the same.
    h1 = tr`${cur} didn't run properly.`;
    lede = tr`Windows goes back to ${offRestart(S).back} at its next restart.`;
  } else if (autoInstalls(S) && u.auto.state === "INSTALLING" && u.auto.waiting_for) {
    // The updater's own sentence while it installs: Windows' restart, the
    // one thing to do, or its way back ("Going back to 0.1.0, because
    // 0.1.1 didn't run properly.").
    h1 = u.auto.waiting_for;
    lede = restartFor(u.auto.waiting_for) ? tr`${restartFor(u.auto.waiting_for)} is installed. Until Windows restarts, ${cur} keeps running.`
      // Windows finishes going back at its restart: the release that
      // didn't run properly runs until then.
      : backRestart(u.auto.waiting_for) ? tr`${cur} didn't run properly. Until Windows restarts, ${cur} keeps running.`
        // The updater's look after Windows' restart says its own time.
        : `${restartedLine(u.auto.waiting_for) ? "" : `${CHECK_TAKES} `}There is nothing to do.`;
  } else if (newer && autoInstalls(S) && u.auto.state === "INSTALLING") {
    // The updater installs it now: nothing to press (docs/releases-feed.md
    // section 10).
    if (urgent) tag = h("span.tag.urgent", tr("Urgent"));
    h1 = tr`Installing ${latest}.`;
    lede = tr("This validator installs it by itself, and then restarts on it.");
  } else if (newer && u.latest_unsafe) {
    // The newest release itself listed unsafe: nothing installs it.
    tag = h("span.tag.urgent", tr("Unsafe"));
    h1 = tr`${latest} is listed as unsafe.`;
    lede = tr`${sentence(u.latest_unsafe)} It isn't installed, by itself or from this page.`;
  } else if (readyDl(u)) {
    // Update now's checked download (node_api::install): what's new and
    // the known issues before Install (2026-11-06).
    if (urgent) tag = h("span.tag.urgent", tr("Urgent"));
    h1 = u.install === "appimage" ? `${latest} is downloaded.` : tr`${latest} is ready to install.`;
    lede = tr("Downloaded and checked against 6529's signed list.");
  } else if (urgent) {
    tag = h("span.tag.urgent", tr("Urgent"));
    h1 = tr`${latest} is an urgent update.`;
    // rc.10: a deadline from the list, its own clear line.
    // One that installs by itself: the strip's words (views.js updateStep).
    // Past the horizon, the strip's one phrase, Update now (rc.25).
    lede = `${u.reason ? `${sentence(u.reason)} ` : ""}${autoNextStep(S) || autoWentBack(S) ? updateStep(S) : signsNoMore(S) ? URGENT_PAST : dueWhen(S) ? tr`Install it before ${dueWhen(S)}.` : tr("Install it as soon as you can.")}`;
  } else if (newer) {
    h1 = tr`${latest} is available.`;
    // Whether it is a test too.
    // Updates that install by themselves say when on the card below.
    // With automatic updates on, the line under the notes says what
    // happens, a release they don't install included.
    // While the node's horizon line stands, its words, never "when it
    // suits you" (rc.25 review).
    const hz = horizonAlert(S);
    lede = `${testRelease(latest) ? tr("It's a test version too. ") : ""}It keeps your key, your authorization and your history.${hz ? ` ${hz.message}` : dl.show && !autoHandles(S) && !autoWentBack(S) ? tr` Install it before ${day}.` : autoInstalls(S) ? "" : tr(" Install it when it suits you.")}`;
  } else if (known) {
    h1 = tr("You're on the newest release.");
    // Why a list from a stranger can be trusted.
    // "a stranger's computer handed mine something".
    // When it was checked is the side card's row; a list another validator
    // passed on, said with its check ("update news from
    // a stranger's computer").
    const when = peers && u.received_unix != null ? tr`6529's newest release list came ${ago(u.received_unix, now)}, passed on by another validator. 6529's signature on it checks out.` : "";
    // The list's deadline said with it, so "newest" never reads as
    // "nothing to do". No horizon date (rc.25).
    const next = due ? `The release list asks for a newer release before ${day}.${due.reason ? ` ${sentence(due.reason)}` : ""}`
      : "When a newer one is out, this page says so.";
    // Past the horizon "newest" never reads as nothing to do (rc.25):
    // the same step Today gives.
    lede = signsNoMore(S) ? tr`This release no longer reads Ethereum. ${horizonStep(S)}` : when || next;
  } else if (u.error) {
    h1 = tr("Couldn't check for updates.");
    lede = tr`${/timed out|timeout/i.test(String(u.error)) ? tr`${"6529.io"} didn't answer.` : sentence(u.error)} Nothing is wrong with this validator. It keeps working and signing${u.check ? ", and tries again within the hour" : ""}.`;
  } else {
    h1 = tr("Not checked yet.");
    lede = u.check ? tr`This validator asks ${"6529.io"} for the signed list of releases soon after it starts, then once an hour.` : tr`The check of ${"6529.io"} is off, so this validator waits for another validator to pass a release list on.`;
  }
  const checking = !!S.updChecking;
  const head = h("div.checknow", btn(checking ? tr("Checking…") : tr("Check now"), { cls: "btn-sm btn-ghost", disabled: checking, busy: checking, on: () => checkNow(S, A) }),
    checking ? h("span.cap", tr("Through Tor it can take a minute or two.")) : null);
  let left;
  if (newer) {
    const ext = { target: "_blank", rel: "noopener noreferrer" };
    // What's new in it, in Today's What's new look (notes.js
    // whatsNewNotes): its notes in full, the releases between it and this
    // one folded under them, as the node checked them (GET
    // /api/v1/releases; rc.13); the list's summary until they are
    // read. No box of its own to scroll.
    const rels = releasesBetween(S, latest, u.current);
    const shown = rels.length ? rels : [{ version: latest, date: u.date, summary: u.notes || "", notes_url: u.notes_url, full: null, text: null }];
    const bare = !shown[0].text && !String(shown[0].summary || "").trim();
    const files = u.files || [];
    const mine = u.install === "appimage" ? files.filter((f) => f.name.endsWith(".AppImage")) : filesFor(O, files, macService(S, O));
    const how2 = hashHow(O, (mine[0] || files.find((f) => f.name !== "release.json") || { name: "FILE" }).name);
    left = [h(`div.card.${unsafe || urgent ? "urgent" : "you"}.updnotes`,
      h("div.wnbar", h("p.wnkick", tr`What's new in ${latest}`, whenOf(shown[0]))),
      bare ? h("p.small.dim.mt8", tr("The release list gives no notes for it.")) : null,
      // The known issues beside the notes once Update now's download is
      // checked, before Install (2026-11-06).
      whatsNewNotes(shown, latest, { key: "update", links: readyDl(u) ? [[`${u.download_url.replace(/\/$/, "")}/known-issues`, "Known issues"]] : [] }),
      // The node's download page (UpdateView.download_url, 6529.io/validator):
      // this page names no remote address of its own.
      // The button says it opens the download page ("Download 0.1.1" promised a file).
      // One primary button: on an unsafe release that is Pause.
      // rc.10: the download (or Update now) is the one primary button
      // unless Pause is.
      autoNext(S, u, now, A, O),
      // While the updater installs, nothing to press.
      (autoInstalls(S) && u.auto.state === "INSTALLING") || offRestart(S) || imageRestart(u) || u.latest_unsafe ? null
        : u.install_file ? updateNow(S, A, O, u, latest, unsafe && signsWrong(S), site)
        : [u.download_url ? h("div.btns.mt22", h(`a.btn.${unsafe && signsWrong(S) ? "btn-ghost" : "btn-primary"}`, { href: u.download_url, ...ext }, h("span", tr`Get ${latest} on ${site}`), icon("out", ""))) : null,
          h("p.cap.mt8", tr("Opens in a new tab."))]),
    // The promise once, in the side card; how to
    // install and check it as closed folds.
    // Not once Update now's download is checked: the card says how it
    // installs (word budgets, docs/ui-words.md).
    readyDl(u) || installing ? null : h("details.card.mt20.foldcard", { "data-key": "installfold" },
      h("summary", h("span.label.m0", tr("Installing it"))), howSteps(how, ".mt12"), h("p.cap.mt8", osCheck(O, site, files.length > 0))),
      // This computer's file only, folded; the full list is on the
      // download page (a wall of SHA-256 codes).
      // On a Mac the page claims no check by macOS (osCheck), so the
      // fingerprint isn't called optional or a second check there
      // (a build before notarization is signed ad hoc).
      // Its own closed fold beside it, so what it needs shows.
      files.length && !readyDl(u) && !installing ? h("details.card.mt12.foldcard", { "data-key": "checkfold" }, h("summary", h("span.label.m0", tr`Check the download (${O.os === "win" ? "optional, needs PowerShell" : O.os === "mac" ? "needs Terminal" : "needs a terminal"})`)),
        // Safe to skip, said first.
        // The reason is the line above it (osCheck).
        h("p.small.mt8", tr`${O.os === "win" ? tr("You can skip this. For a second check, compare") : tr("To know the download is 6529's, compare")} the file's SHA-256 with the one below, from the release list 6529 signed. ${site} lists every file of ${latest}.`),
        mine.length ? h("ul.files.mt16", mine.map(fileRow)) : null,
        (() => { const list = files.find((f) => f.name === "release.json"); return list ? h("details.ways.mt16", h("summary", tr("The release's list of files")), h("ul.files.mt16", [fileRow(list)])) : null; })(),
        h("details.ways.mt8", h("summary", tr("How to see a file's SHA-256")), cmdline(how2[0], how2[1]))) : null];
  } else {
    left = [h("details.card.foldcard", { "data-key": "nextfold" }, h("summary", h("span.label.m0", tr("When the next one is out"))), howSteps(how, ".mt12"), h("p.cap.mt8", osCheck(O, site)))];
  }
  // First things first: Pause, before the release card,
  // with why beside it.
  // rc.10: Pause only where the release can sign wrong; the reason is
  // the lede's.
  if (unsafe && signsWrong(S)) left.unshift(h("div.mb20", h("div.btns", pauseButton(S, A)), howBox(`${sentence(u.unsafe_reason)} ${autoInstalls(S) ? tr("Nothing pauses by itself.") : tr("Nothing installs or pauses by itself.")}`, "privacy", "updates", tr("Why it's unsafe"))));
  // This validator and its check, in the aside.
  const kv = [
    ["Version", cur],
    known ? [tr("Newest release"), newer ? `${latest}${unsafe ? " (replaces this unsafe version)" : urgent ? ", urgent" : ""}` : `${latest}, this one`] : null,
    // "a stranger's list, how do I know it's genuine?".
    [tr("Release list"), peers ? tr("From another validator, with 6529's signature checked") : u.source ? "From 6529.io" : tr("None yet")],
    checked ? ["Checked", checked.charAt(0).toUpperCase() + checked.slice(1)] : null,
    failed ? [tr("Last tried"), ago(u.attempted_unix ?? now, now).replace(/^./, (c) => c.toUpperCase())] : null,
    // In minutes while it is within the hour, so the line stays short.
    readyDl(u) ? null : [tr("Next check"), !u.check ? "Off" : u.next_check_unix == null ? tr("Within the hour") : u.next_check_unix - now < 60 ? tr("Any moment") : u.next_check_unix - now < 3600 ? tr`In ${plural(Math.round((u.next_check_unix - now) / 60), "minute")}` : tr`About ${hereFrom(u.next_check_unix, now)}`],
  ].filter(Boolean);
  // Check now inside the card it acts on.
  const aside = [h("div.card", h("span.label", tr("This validator")),
    // This validator's facts, rows of data (docs/ui-words.md).
    h("dl.kv", { "data-words": "data" }, kv.map(([k, v]) => [h("dt", k), h("dd", v)])),
    h("div.checkrow.mt12", head),
    failed && known ? h("p.small.quietline.mt12", icon("info", "g dim"), h("span", tr`The last check didn't work because ${u.error}. This page shows the list it held from before.`)) : null,
    // Not where the lede already gives the date (rc.10: an urgent update,
    // or an unsafe release to update, with the list's deadline).
    timeMs(u.deadline_unix, "s") !== null && (u.install === "appimage" || !(dueWhen(S) && newer && (urgent || unsafe) && !signsWrong(S))) ? h("p.small.mt12", tr`The release list asks you to install a newer release before ${dayDate(Math.floor(u.deadline_unix / DAY))}.${u.deadline_reason ? ` ${sentence(u.deadline_reason)}` : ""}`) : null,
    // The standing facts once, under a quiet heading (the same paragraphs on every state). Who passes release
    // news on, and why it can be trusted ("strangers
    // send me updates?").
    h("hr.rule"), h("span.label", tr("About updates")),
    // How release news reaches it at the end of the paragraph (14
    // Nov: no fold alone on a line).
    h("p.cap", u.install === "appimage" ? "Keep the hidden update folder beside the AppImage. If the new version fails to start, use the download page."
      : autoInstalls(S) ? tr("This validator installs 6529's signed releases by itself, after the day's vote. Nobody else can change the program on your computer.")
      // On, but the updater can't install here now: the line on this page
      // says why.
      : autoBlocked(S) ? tr("Updates don't install by themselves now, for the reason this page gives. Nobody else, 6529 included, can change the program on your computer.")
        : tr("You install every update yourself. Nobody else, 6529 included, can change the program on your computer."),
      howBox(tr`News of a release can reach this validator from other validators. It trusts only lists that 6529 signed, so nobody else can fake one.${rcWords(cur) ? ` ${rcWords(cur)}` : ""}`, "privacy", "updates", tr("How release news reaches it"))),
    // With no newer release, automatic updates' line is here: off, or
    // what stops them.
    newer ? null : autoNext(S, u, now, A, O),
    goBack(S, "mt8"))];
  // The check of 6529.io switched off: said first, with the way back.
  if (!u.check) left.unshift(h("div.card.tight.dashed.mb20", h("div.row", icon("info", "g dim"), h("b", tr`The check of ${"6529.io"} is off.`)),
    // Why Check now is still there.
    h("p.small.dim.mt4", `Other validators still pass new release lists on, so this page still hears of a new release.${u.auto && u.auto.on ? tr(" Nothing installs by itself while it's off.") : ""} Check now asks 6529.io once.`),
    h("a.more", { href: "/settings#update-check", "data-nav": "" }, h("span", tr("Turn it on in Settings")), icon("arrow", ""))));
  const main = mainOf(page([h("span.label", tr("Updates")), tag], h1, lede),
    h("section.split", h("div", left), h("aside", aside)));
  return { top: { on: "", crumb: tr("Updates") }, banner: imageWarning(S, true), main, tab: "settings", title: tr("Updates") };
}

// Pause signing where a page asks for it ("Press
// Pause signing on the This Mac page" with no button there).
export function pauseButton(S, A) {
  const paused = S.status && S.status.signing_paused;
  if (!A) return null;
  return btn(paused ? "Resume signing" : "Pause signing", { cls: "btn-sm btn-primary", icon: paused ? "dot" : "pause", on: () => A.control({ command: paused ? "resume_signing" : "pause_signing" }, paused ? "Signing resumed." : `Signing is paused. Resume any time from here or the ${machine(S).This} page.`) });
}

// ---------------------------------------------------------------- Leave (§5.13)
// How to remove the app and its data on this system. Removing the app alone
// keeps the key and data on every system but Linux's purge (launcher.sh,
// validator.wxs), so the folder is named ("deletes its
// key and data" was false).
function removeWords(S, O) {
  const dir = (S.setup && S.setup.places && S.setup.places.data_dir) || null;
  // How to find the folder, too (the Library folder is
  // hidden in Finder).
  if (O.os === "mac") return tr`Quit the app, stop and remove its login item, the updater and the validator in Terminal (Settings › Leave › Uninstall shows the lines), drag the app to the Trash, then delete the folders ${dir || "~/Library/Application Support/6529-validator"} and ${MAC_APP_DIR}.`;
  // A hidden system folder, found the one way that works.
  if (O.os === "win") return tr`Uninstall it in Windows Settings › Apps, then paste ${dir || "C:\\ProgramData\\6529-validator"} into File Explorer's address bar and delete that folder.`;
  if (O.os === "linux" || O.os === "pi") return "In a terminal, run sudo apt purge 6529-validator. It removes the program and its data folder.";
  return tr("Remove the app, then delete the validator's data folder.");
}

// The days signed stay in the public record, in Today's words (views.js
// certsStay: "The 1 days" here and "The one
// day" there).
// "six years of my record on strangers' computers after
// I leave?": the record said as public, without how long validators keep
// it (Help › How a day is agreed says). Today's certsStay says the same.
const recordStays = certsStay;
// Mac uninstall, one step at a time, the folder's path to copy
// (one five-sentence paragraph with a path inside it).
// The Mac app's three LaunchAgents, in the order to remove them: the app's
// own (Start at login), the updater's, then the validator's, so no run of
// the updater loads the validator's again meanwhile (rc.26). crates/app
// holds the labels (autostart::MAC_LABEL, update::UPDATER_AGENT,
// control::MAC_AGENT); a test reads them from there.
export const MAC_AGENTS = ["io.6529.validator.app", "io.6529.validator.updater", "io.6529.validator.agent"];
// The app's own folder (sys::app_dir): its settings, its log, and the
// release before, kept for Go back. No key.
const MAC_APP_DIR = "~/Library/Application Support/6529 Validator";
// One line for each: launchd stops it, then its file goes, so nothing
// starts it again.
export const macAgentLines = () => MAC_AGENTS.map((l) => `launchctl bootout gui/$(id -u)/${l}; rm -f ~/Library/LaunchAgents/${l}.plist`);

function removeSteps(S, O) {
  const dir = (S.setup && S.setup.places && S.setup.places.data_dir) || null;
  if (O.os !== "mac" || O.rack) return null;
  const path = dir || "~/Library/Application Support/6529-validator";
  // A path, not a command: no "$", and it breaks after a separator, never
  // inside a word ("/Users/you/Library/Appl" then
  // "ication" at 390).
  const pathLine = (p) => h("div.cmdline", h("div.cmdrow", h("code.cmd.pathcmd", pathParts(p, true)), copyBtn(p, "the folder's path")));
  return h("ol.plainsteps.numbered.mt8",
    // While it runs, the app starts the validator again when it stops.
    h("li", tr("Quit the app: in the menu of the 6529 Validator logo in the menu bar, choose Quit app.")),
    h("li", tr("In Terminal, paste these three lines. They stop the app's login item, the updater and the validator, and delete the files that start them. If a line says “Boot-out failed: 3: No such process”, that one wasn't running, and that's fine."), cmdline(null, macAgentLines())),
    h("li", tr("Drag the app from Applications to the Trash.")),
    // What the folder holds ("afraid to delete a folder
    // in Library").
    h("li", tr("In Finder, choose Go › Go to Folder, paste this path and delete that folder. It holds the validator's signing key, its record of the days it signed and its settings. To validate again later, install again and make a new key: don't keep a copy of this folder to put back."), pathLine(path)),
    h("li", tr("Then delete the app's own folder the same way. It holds the app's settings, its log and the release before, kept for Go back. No key."), pathLine(MAC_APP_DIR)));
}

// This computer's place in the account's newest authorization (rc.20: on
// an old computer whose key the new one had already left out, Uninstall
// signed an authorization with no keys and so stopped the new computer
// too): whether it lists a key this computer holds, and the other
// computers' keys with their shares.
// top: the highest number of the account's authorizations this page
// holds, a void one too (the node drafts after it), for the wallet step's
// check (grant.js staleDraft).
export function leaveKeys(S) {
  const st = S.status;
  const g = latestGrant(S);
  const held = (id) => st.keys.some((k) => sameKeyId(k.key.key_id, id));
  const rows = g ? g.keys.map(([id, share], i) => ({ id, share, pubkey: (g.pubkeys || [])[i] || localPubkey(S, id) })) : [];
  const all = [...((S.keys && S.keys.grants) || []), ...(st.account && st.account.latest_grant ? [st.account.latest_grant] : [])];
  const top = g ? Math.max(g.auth_version, ...all.filter((x) => x && x.state !== "DRAFT" && sameKeyId(x.account, g.account)).map((x) => Number(x.auth_version) || 0)) : null;
  return { g, top, listed: rows.some((r) => held(r.id)), others: rows.filter((r) => !held(r.id)) };
}
// The authorization that stops only this computer's key: the other
// computers' keys, each keeping its proportion, as Keys' Stop on another
// computer's row makes it (stopKey).
// Uninstall's plans carry the newest authorization the page held (after):
// the wallet step refuses a draft on top of a newer one this page hadn't
// seen (grant.js staleDraft), so a page behind the network can't stop
// another computer's key.
export function leavePlan(L) {
  const shares = apportion(L.others.map((r) => Number(r.share)), SHARE_TOTAL);
  return { variant: "edit", leaving: true, uninstall: true, account: L.g.account, version: L.g.auth_version, after: L.top, keys: L.others.map((r, i) => [r.id, shares[i]]), pubkeys: L.others.map((r) => r.pubkey) };
}
// What the validator knows of the other computers: their keys in the
// authorization, never whether they are on.
const othersKeys = (n) => (n === 1 ? "your other computer's key" : `your ${n} other computers' keys`);
const othersKeep = (n) => (n === 1 ? "Your other computer's key stays authorized." : `Your ${n} other computers' keys stay authorized.`);

export function leave(S, A, sub) {
  const st = S.status;
  const O = machine(S);
  const g = latestGrant(S);
  const L = leaveKeys(S);
  // The same test as Today's "ended" state (views.js derive).
  const revoked = g && g.keys.length === 0 && (g.state === "EFFECTIVE" || (g.effective_from_day != null && g.effective_from_day <= st.today));
  if (revoked) {
    // One count per day, as History counts (the same day
    // counted twice from two lists).
    const R = record(S);
    const n = R.certs;
    const first = firstSigned(S);
    // The record being left, not three lines on an empty page.
    // Only the days signed: empty slots after the stop read as missed days.
    const days = first != null ? keyDays(S, Math.max(first, st.today - 13), st.today, true).filter((x) => x.st === "signed").map((x) => ({ ...x, today: false })) : [];
    const main = mainOf(h("section.setup.center", h("div.center-text", h("span.mark.ok", icon("checkc"), tr("Done")), h("h1.display.mt14", tr("Thank you for validating.")),
      h("p.lede", n ? tr`Your key no longer counts. ${recordStays(n, "it")}` : tr("Your key no longer counts. Your authorization stays in the record.")),
      days.length ? h("div.card.tight.mt20.recordleft", h("span.label", tr("Your record")), quilt(days), h("p.cap.mt8", [first != null ? `First signature ${dayDate(first)}` : null, signedDayOne(S) ? "signed the network's first day" : null, recordWords(R)].filter(Boolean).join(" · "))) : null,
      h("p.cap.mt16", tr`${isTest(S) ? tr("Stop the test validator in its terminal when you're done.") : tr`To remove it now, ${removeWords(S, O).charAt(0).toLowerCase()}${removeWords(S, O).slice(1)}`} To validate again, install it again, make a new key and sign once with your wallet.`))));
    return { top: { plain: true }, main, foot: false, title: tr("Thank you") };
  }
  if (sub === "uninstall") {
    const stopUnin = g && g.keys.length === 0 && g.effective_from_day != null && g.effective_from_day > st.today ? g.effective_from_day : null;
    // Today's signature, signed and not final yet, still joins a
    // certificate, said where the record is.
    const todayRec = derive(S).rec;
    const todayOwn = todayRec && todayRec.day === st.today ? ownKey(todayRec) : null;
    const R0 = record(S);
    const pendingToday = R0.pending.includes(st.today) || (todayOwn && todayOwn.outcome === "SIGNED" && !(todayRec.certificate && finalNow(S, todayRec.certificate)));
    const me = st.keys[0] || null;
    // The newest authorization, from a later day, leaves this computer's
    // key out while it still counts today: the wallet's step is done.
    const dropFrom = !stopUnin && !L.listed && st.keys.some((k) => k.granted_for) && g && g.effective_from_day != null && g.effective_from_day > st.today ? g.effective_from_day : null;
    const doneFrom = stopUnin || dropFrom;
    // Nothing for a wallet to sign: this computer's key isn't in the
    // authorization, so Uninstall only removes the app (rc.20).
    const none = !doneFrom && !L.listed;
    // Its key and other computers' keys: stopping only its key comes first,
    // every key is the second choice, said as such (rc.20).
    const two = L.listed && L.others.length > 0;
    const every = two && S.uninstallChoice === "every";
    const n = L.others.length;
    const record0 = `${R0.certs ? recordStays(R0.certs, O.this) : ""}${pendingToday ? `${R0.certs ? " " : ""}Today's signature joins its certificate at ${here(todayOwn ? todayRec.window.final_at : st.today * DAY + 19 * 3600 + 1800)}.` : ""}`;
    // Why there is nothing to sign, first (rc.20).
    const why = !none ? "" : !me ? tr`${O.This} has no key, so there is nothing to sign.`
      : tr`${O.This}'s key ${onceListed(S, me) ? "is no longer" : "isn't"} in your authorization, so your wallet has nothing to sign.${n ? ` ${othersKeep(n)}` : ""}`;
    const lede = [why, record0].filter(Boolean).join(" ");
    const radio = (v, title, sub2) => h("button", { class: `radio${(v === "every") === every ? " on" : ""}`, type: "button", role: "radio", "aria-checked": (v === "every") === every ? "true" : "false", onclick: () => { S.uninstallChoice = v; A.rerender(); } }, h("span.rd"), h("div", h("b", title), h("span", sub2)));
    const sign = () => { S.grantPlan = two && !every ? leavePlan(L) : { variant: "revoke", uninstall: true, account: g && g.account, after: L.top ?? undefined, keys: [] }; A.go("/grant"); };
    // How a Mac, Windows or a test removes it.
    const how = `${isTest(S) ? " Stop the validator in its terminal, then delete the data folder it ran with." : removeSteps(S, O) ? "" : ` ${removeWords(S, O)}`}`;
    const steps = isTest(S) || !removeSteps(S, O) ? null : h("details.ways.mt8", { "data-key": "removesteps", open: doneFrom || none ? true : null }, h("summary", tr("The steps")), removeSteps(S, O));
    const main = mainOf(h("section.setup", h("div", h("div", { "data-answer": "" }, h("span.label", tr("Leave · uninstall")), h("h1.display.mt14", none ? tr("Uninstall in one step.") : tr("Uninstall in two steps.")),
      // P53 §13.1: a stopped key can't sign a new day, but a copy can still
      // sign an old one a second time ("can never sign"
      // was false). Why the keys go first, and that nothing breaks if they
      // don't, behind its How? ("what if I only drag the
      // app to the Trash?").
      // The steps say the order, so the lede says what stays (14 Nov:
      // the lede repeated the steps); why the keys go first is step 1's.
      lede ? h("p.lede", lede) : null),
      none
        // One step, open, with nothing before it (rc.20).
        // The terminal's way inside the step, not alone under the card.
        ? h("ol.checks.card.tight.mw620.mb24.mt16", h("li.now", icon("trash"), h("div", tr`Remove 6529 Validator from ${O.this}`, how.trim() ? h("span.sub", how.trim()) : null, steps, terminalLink("Do it from a terminal")), h("span.r", "")))
        : h("ol.checks.card.tight.mw620.mb24.mt16",
          doneFrom ? h("li.done", icon("checkc"), h("div", stopUnin ? tr("Your wallet stopped your keys") : tr`Your wallet stopped ${O.this}'s key`, h("span.sub", stopUnin ? tr`Done. No key signs from ${dayDate(stopUnin)}.` : tr`Done. It signs nothing from ${dayDate(dropFrom)}. ${othersKeep(n)}`)), h("span.r", "done"))
            // The button inside the step it belongs to (under
            // step 2 it read as coming after deleting the folder).
            // Fewer words; when it takes effect is the
            // Stop card's.
            : h("li.now", icon("wallet"), h("div", two && !every ? tr`1. Your wallet signs once to stop ${O.this}'s key` : two ? tr("1. Your wallet signs once to stop every key") : tr("1. Your wallet signs once to stop your keys"),
              h("span.sub", tr("Every validator is told. Signing it costs no gas. "), two && !every
                ? howBox(tr`If you only remove the app, nothing breaks, but ${O.this}'s share of your identity goes unsigned each day. Stopping its key ends it tomorrow, so no old copy can sign a new day.`, "keys", "lost", tr("Why stop its key first"))
                : howBox(tr("If you only remove the app, nothing breaks. Your identity stops counting after 7 days without a signature. Stopping your keys ends them tomorrow, so no old copy can sign a new day."), "keys", "lost", tr("Why stop your keys first"))),
              two ? h("div.radios.full.mt12", { role: "radiogroup", "aria-label": tr("Which keys to stop") },
                radio("this", tr`Only ${O.this}'s key`, othersKeep(n)),
                radio("every", tr("Every key"), tr`${n === 1 ? "Your other computer's key" : `Your ${n} other computers' keys`} too. Your identity stops counting until you authorize a new key.`)) : null,
              h("div.btns.mt12", btn(tr("Sign with your wallet"), { icon: "wallet", on: sign }))), h("span.r", "")),
          // When first, then how; "its page" said as what it shows (which page, and what will it say?).
          // When, in what step 1's page says; a Mac's
          // removal as numbered steps.
          // Where "Received by" shows, in fewer words.
          h(doneFrom ? "li.now" : "li.wait", icon("trash"), h("div", `2. Remove 6529 Validator from ${O.this}`, h("span.sub", `${doneFrom ? tr`Do this from ${dayDate(doneFrom)}.` : tr("Do this after step 1 shows “Received by” and a number of validators.")}${how}`), steps), h("span.r", ""))),
      // The two other ways on one line under the steps (14 Nov).
      none ? null : h("div.howrow.otherways", doneFrom ? null : h("a.small", { href: "/keys/add", "data-nav": "" }, tr("Move to a new computer instead")), terminalLink("Do it from a terminal"))),
      // Step 2 says how, for this system; no side box repeating it word for
      // word. With no system known, all three.
      O.os || isTest(S) ? null : h("aside.side", h("div.card", h("span.label", tr("Removing it")), h("ul.list.tight",
        h("li", icon("computer"), h("span", h("b", tr("Mac. ")), removeWords(S, { os: "mac" }))),
        h("li", icon("computer"), h("span", h("b", tr("Windows. ")), removeWords(S, { os: "win" }))),
        h("li", icon("terminal"), h("span", h("b", tr("Linux. ")), removeWords(S, { os: "linux" }))))))));
    return { top: { on: "" }, main, tab: "settings", title: tr("Uninstall") };
  }
  const choice = (ic, t, sp, b, o) => h(o.href ? "a" : "button", { class: `choice${o.last ? " last" : ""}${o.danger ? " danger" : ""}${o.lead ? " lead" : ""}`, href: o.href, "data-nav": o.href ? "" : null, type: o.href ? null : "button", onclick: o.on }, h("span.ci", icon(ic, "")), h("b", t), h("span", sp), h("span.go", b, " ", icon("arrow", "")));
  const paused = st.signing_paused;
  const R = record(S);
  const n = R.certs;
  // Keys already stopped from a later day: say so, Uninstall next
  // (Leave still offered "Stop your keys" after it was done).
  const stopping = g && g.keys.length === 0 && g.effective_from_day != null && g.effective_from_day > st.today ? g.effective_from_day : null;
  // Today's signature, signed and not final yet, still joins a certificate
  // ("the 2 certificates" beside Today's "3 days signed"):
  // the node's list (RecordView.signed_not_final), else today's record.
  // All three choices in the headline; the
  // record on Uninstall only (a 38-word lede).
  // Today's signature, signed and not final yet, still joins a
  // certificate, said where the record's count is.
  const todayRec = derive(S).rec;
  const todayOwn = todayRec && todayRec.day === st.today ? ownKey(todayRec) : null;
  const pendingToday = R.pending.includes(st.today) || (todayOwn && todayOwn.outcome === "SIGNED" && !(todayRec.certificate && finalNow(S, todayRec.certificate)));
  const pendingCert = pendingToday ? ` Today's signature joins its certificate at ${here(todayOwn ? todayRec.window.final_at : st.today * DAY + 19 * 3600 + 1800)}.` : "";
  // rc.26: where the account's authorization leaves this computer's key
  // out, a wallet's signature has nothing of this computer's to stop (it
  // would stop only other computers' keys): no Stop your keys. A key no
  // authorization of the account lists any more is retired, as Keys
  // retires one, after a confirm step (retireBlock); else there is no
  // third choice.
  const me = st.keys[0] || null;
  const retire = stopping == null && !L.listed && retirable(S, me);
  const asked = retire && S.retireAsk === me.key.key_id;
  const head = stopping != null ? tr("Your keys are stopping.") : L.listed ? tr("Pause, stop your keys or uninstall.") : retire ? tr("Pause, retire this key or uninstall.") : tr("Pause or uninstall.");
  const main = mainOf(page(h("span.label", tr("Leave")), head, stopping != null ? `From ${dayDate(stopping)} no key signs for your identity.${n ? ` ${recordStays(n, O.this)}` : ""}${pendingCert}` : "Pause changes the least. None of these touches your NFTs, funds or wallets."),
    h("section.choices",
      // History's words for a week without a signature, true only if no
      // other computer of yours signs; a neutral card,
      // the headline says it changes the least.
      // The knotted week sentence, and "does pausing
      // hurt me?": that it is never a fault first, the week said plainly.
      choice(paused ? "dot" : "pause", paused ? "Resume signing" : "Pause signing", paused ? `Signing is paused${st.paused_unix ? ` since ${whenHere(st.paused_unix)}` : ""}. Resume any time, and it signs again as soon as it can.` : `${O.This} signs nothing until you resume. Pausing is never a fault. If no key of yours signs for 7 days, your identity stops counting until one signs again.`, paused ? "Resume" : "Pause", { on: () => A.control({ command: paused ? "resume_signing" : "pause_signing" }, paused ? "Signing resumed." : `Signing is paused. Resume any time from here or the ${O.This} page.`) }),
      // Rose only for the step that removes the app.
      // Once the keys stop, the way back is the quiet lead.
      stopping != null ? choice("checkc", tr("Keys stopped"), tr`No key signs from ${dayDate(stopping)}. To validate again, authorize a key.`, tr("Validate again"), { href: "/setup/authorize", lead: true })
        // What the signature does, before how (signing
        // to take permission away felt upside down).
        // Whether it is final, and the lost computer pointed to its own way
        // when the account has another key.
        : L.listed ? choice("stop", tr("Stop your keys"), tr`One signature from your wallet stops every key, from tomorrow. Your identity stops counting until you authorize a new key.${g.keys.length > 1 ? " For one lost computer, Keys › Stop a lost computer's key stops only its key." : ""}`, tr("Stop your keys"), { href: "/keys/stop" })
        : asked ? h("div.card.tight", h("b", tr`Retire key ${keyCode(me.key.pubkey)}`), retireBlock(S, A, me))
        : retire ? choice("key", tr("Retire this key"), tr`${O.This}'s key is no longer in your authorization, so there's no key to stop. Retire it and ${O.this} never signs with it again. No wallet signs.`, tr("Retire"), { on: () => { S.retireAsk = me.key.key_id; A.rerender(); } })
        : null,
      // Red only on the step that removes something (a red card before anything is removed).
      // What Uninstall stops, for this computer's place in the
      // authorization (rc.20): only its key when other computers sign too,
      // nothing when the authorization no longer lists it.
      choice("trash", tr("Uninstall"), !L.listed ? tr`Remove the app and its data from ${O.this}.${L.others.length ? ` ${othersKeep(L.others.length)}` : ""}`
        : L.others.length ? tr`Stop ${O.this}'s key, then remove the app and its data. ${othersKeep(L.others.length)}`
          : tr`Stop your keys, then remove the app and its data from ${O.this}.`, tr("Uninstall"), { href: "/leave/uninstall", last: true })));
  return { top: { on: "" }, main, tab: "settings", title: tr("Leave") };
}

// How to open this page again, signed in, in the system's own words (the
// installers' entries run `validator open`): no terminal for a desktop.
export function reopenWords(O) {
  if ((O.rack && O.os !== "win") || O.os === "pi" || (O.os === "linux" && O.tray == null)) return tr`run ${"validator open --print"} on the validator and open the link it prints.`;
  return { mac: "open 6529 Validator from Applications.", win: "open 6529 Validator from the Start menu.", linux: "open 6529 Validator from the app menu." }[O.os] || "open 6529 Validator from your apps.";
}

// The strip of a page whose sign-in ended (app.js sessionStrip), with the
// way back in the system's words. After an update it says so (rc.20:
// testers read the update's restart as something they had done).
export function signedOutWords(O, updated) {
  return [updated ? tr("The validator was updated, so this page was signed out. ") : tr("This page was signed out. "), tr`To change settings again, ${reopenWords(O)}`];
}
// The line of a page left open across an update that didn't reload by
// itself (app.js checkBuild, lib.js staleStep), beside its Reload button.
export function staleWords(signedOut) {
  return [signedOut ? tr("The validator was updated, so this page was signed out. ") : tr("The validator was updated. "), tr("Reload for the new version.")];
}

// How to start the validator again when the page loses touch with it, in
// the system's own words.
export function startWords(O) {
  if ((O.rack && O.os !== "win") || O.os === "linux" || O.os === "pi") return "On the validator, validator status says whether the validator service is running, and the service manager starts it again.";
  return { mac: "If the validator service isn't running, open 6529 Validator from Applications or restart this computer.", win: "If the validator service isn't running, restart this computer. That starts it." }[O.os] || tr("If the validator service isn't running, open 6529 Validator or restart the computer.");
}

// How to restart the validator now, in this system's words (the Mac app has no window to quit, and reopening it doesn't
// restart a running validator; Windows has no app).
// Restarting the validator, never the whole computer, where the system
// has a way ("restart this PC to change a country?").
// When the validator next starts, in this system's words ("when is the restart?").
export function nextStartWhen(S, O) {
  if (isTest(S)) return "when you start it again in its terminal";
  if (O.os === "mac" && !macService(S, O) && !O.rack) return "such as when you next log in";
  return `such as when ${O.this} next starts`;
}
export const nextStartWords = (S, O) => tr`It takes effect the next time the validator service starts, ${nextStartWhen(S, O)}.`;
// By system first, then the mode (UI-03: a Windows server in a data center
// was told to run systemctl). A Mac's system service restarts as
// docs/install/operations.md says.
export function restartWords(S, O) {
  if (isTest(S)) return tr("To use it now, stop the validator in its terminal and start it again.");
  if (O.os === "win") return tr("To use it now, open the Services app, right-click 6529 Validator service and choose Restart.");
  if (O.os === "mac" && macService(S, O)) return "To use it now, run sudo launchctl kickstart -k system/io.6529.validator in Terminal.";
  if (O.os === "mac") return tr("To use it now, click the 6529 Validator logo in the menu bar, choose Stop the validator service, then choose Start the validator service.");
  if (O.rack || O.os === "linux" || O.os === "pi") return "To use it now, run sudo systemctl restart 6529-validator in a terminal.";
  return tr`To use it now, restart ${O.this}.`;
}

// " --data-dir DIR" where the node names the folder the CLI needs.
function dataDirArg(S) {
  const d = normPath((S.status && S.status.cli_data_dir) || (S.session && S.session.data_dir) || null);
  return d ? ` --data-dir ${shellWord(d)}` : "";
}

// ---------------------------------------------------------------- How keys work (B26)
// B26: "the keys, how much they matter, is it important to keep
// backups, why they should be on your computer, how they interact with
// others, how you sign for them, are they a problem if someone finds them,
// this is all very unclear". One explainer, word for word the same as
// docs/keys.md (tools/keys.test.mjs checks it), each answer checked
// against P53 and the code: §5.1 (what the key signs), §5.2 and §5.4 (the
// authorization, replacing it, the day it counts from), §6.4 (shares),
// §13.1 and VA8 (a double vote), the keystore beside its password file
// (secrets/password).
// A string is a paragraph; an array is a list.
// The stolen-wallet help's second step by the rule in force (30
// Nov: no date on the page): rule version 7's payer in the present tense
// once it is in force, the identity's balance before it, and both, dated,
// while this validator hasn't read the chain. docs/keys.md can't switch,
// so it keeps the dated one, KEY_FAQ's (recheck the date at each cut).
const LEAVE_STEP = "Take each wallet you keep out of the identity: on the validator's page, open Identity and choose Leave this identity, signed by the wallet that leaves.";
function leaveSteps() {
  return {
    now: tr`${tr(LEAVE_STEP)} The wallet that leaves pays its fee when the identity has too little left in it, so keep a little in that wallet. Send nothing to the stolen wallet.`,
    before: tr`${tr(LEAVE_STEP)} Each leave's fee comes from the identity's balance. If it's empty, add a little first with Add ${"$fake6529"} on the same page, and leave right after, because the thief can take it too.`,
    dated: tr`${tr(LEAVE_STEP)} From Tuesday 1 December, the wallet that leaves pays its fee when the identity has too little left in it, so keep a little in that wallet. Send nothing to the stolen wallet. Before that, each leave's fee comes from the identity's balance: if it's empty, add a little first with Add ${"$fake6529"} on the same page, and leave right after, because the thief can take it too.`,
  };
}
export const LEAVE_STEPS = leaveSteps();
// The stolen-wallet answer's way out without signing rules: where the
// page can't remove another wallet yet (`where`: "this page" here, "the
// validator's page" in docs/keys.md), and the step after leaving.
export const STEP_WITH_RULES = "With signing rules, remove it on Identity: Remove a wallet.";
export const STEP_INTRO = (where) => tr`${STEP_WITH_RULES} Without them, ${where} can't remove another wallet yet, so:`;
export const LEAVE_TODAY = "Leave today too: if the stolen wallet is your only long-standing wallet, the thief can set signing rules at once that stop your wallets leaving on their own.";
// KEY_FAQ as this validator shows it: the step for the rule it has read.
export function keyFaq(S) {
  const c = S && S.chain;
  const steps = leaveSteps();
  const step = rulesV7(c) ? steps.now : ruleKnown(c) ? steps.before : steps.dated;
  return KEY_FAQ.map(([q, blocks]) => [q, blocks.map((b) => (Array.isArray(b) ? b.map((x) => (x === LEAVE_STEPS.dated ? step : x)) : b))]);
}
export const KEY_FAQ = [
  // The key also signs proof of possession in its authorization and
  // a statement for a connected validator that asks.
  ["What the key is", ["The validator makes this key on your computer when you set it up. The key signs your identity's daily TDH result. It can also sign reports on how your validator worked it out and how it compared with 6529.io. It signs two kinds of proof that it is a real validator key, one in your authorization and one for a connected validator that asks. When your validator takes part in the chain, it uses the key to sign blocks and votes."]],
  // How long, in plain lengths ("longer" meant nothing
  // until Help gave 365 and 1,461 days; protocol exclusion.rs
  // EXCLUSION_LADDER).
  ["How much it matters", ["The validator key can't move NFTs or spend from your wallet. Keep the key on one computer. If it signs two different TDH results for the same day, the network stops counting your identity's signatures for 30 days. A repeat within two years can cost a year or more. You'll need fresh keys to return."]],
  ["Why it lives on your computer", ["Your validator has to sign while you're away. Your wallet stays separate. It signs an authorization when you set up or change your keys. If you use a separate chain authorization, update it too when you replace the keys that vote on blocks."]],
  // Which backups and why, so the key step's "Time Machine is fine" and
  // this agree (from 0.28.1 the validator adds its folder
  // to Time Machine's exclusions at each start, whoever set it up).
  ["No backup needed", ["If you lose the key or the computer it's on, install the validator again. It makes a new key, and one signature from your wallet swaps it in for the old one. Never put an old copy of the validator's folder back from any backup, because an old copy can make the key sign a day twice. That includes the signer folder inside it, the key's signing record: never put an older one back over the one in use. Settings › Where it lives shows where the validator's folder is.", "On a Mac, the validator keeps its folder out of Time Machine each time it starts, whoever set the folder up. Restoring your Mac from Time Machine is safe once the validator on the old computer is off and stays off. An older backup can still hold the folder, and two computers running one key can sign twice."]],
  // The move to a new computer, kept here for the day it comes (on the key step it was forgotten by then). The choice by its
  // label (grant.js keepChoice: "keep the old key" and
  // "keep only the new one" read as two orders).
  ["A new computer", ["On a new computer, install the validator fresh. Its Authorize step asks about your old key. Choose “Keep only this computer's key”.", "If a tool moves your files to the new computer, such as Apple's Migration Assistant or a Windows transfer tool, first turn the validator off on the old computer and leave it off. On a Mac, click the 6529 Validator logo in the menu bar and choose Stop the validator service. On Windows, uninstall it in Windows Settings › Apps. Otherwise two computers run one key, which can make the network ignore your identity's signatures. Move the validator's whole folder or none of it. Never copy its keys folder on its own: without its signing record, the key can sign twice."]],
  // B28's sentence, with the connect step's next sentence
  // under it wherever it shows ("did I ever
  // consolidate?").
  ["How you authorize it", [
    "Without signing rules, you can use any wallet in the identity that holds your TDH. With signing rules, use the wallet they name for your validator. A wallet in no identity counts on its own. A vault such as a Safe can't sign this authorization. Your wallet signs one message listing your validator keys and each key's share. Signing this authorization costs no gas and moves nothing. It usually counts from the next day's result and replaces the previous authorization. Until it counts, your computer is a Watcher. It follows the network and checks each day's result without signing. From then on it's a Signer.",
    "Your validator sends the authorization to the validator network. Every validator keeps a copy, so it can check that your keys may sign for your identity. Anyone who runs a validator or reads the network's daily records can see these:",
    ["your wallet address, each key's public code and its share;", "which of your keys signed each day;", "each key's daily report, which names its continent, the kind of place it runs in, such as a home or a data center, and the Ethereum server or node software it used."],
    // 2026-11-02 (D159): the home and data-center lines, and the
    // continent's switch.
    "None of it holds your IP address or the keys themselves. Your country stays on this computer unless you turn on Show my country. In a data center your address is public, so your reports name the country. Switching off Show my location, in Settings, takes the continent and the kind of place out. Reports travel between validators, including the built-in peers. The validator sends no report to Ethereum."]],
  ["How your keys work together", ["An authorization lists up to 16 keys, one per computer, and you choose each key's share of your identity. The shares add up to 100%. Each key's signature counts only for its own share. If a computer is off, its share isn't counted that day, and the other keys don't sign for it. Never put one key on two computers."]],
  // A past day up to two years back: evidence counts for 730 days (P53
  // §13.1; protocol exclusion.rs REPEAT_WINDOW_CYCLES), checked against
  // the roster a validator stored for the day once the day has left its
  // memory (B105: node inbound.rs evidence, driver.rs named_key; the old text said "the last 8 days", which only the bug made true).
  // Who can do harm, in place of "by accident" (a thief
  // acts on purpose).
  ["If someone gets your key", [[
    "They could sign the daily result as your identity, for that key's share.",
    "If the key signs two different TDH results for one day, your identity loses its vote for 30 days. A repeat within two years can cost a year or more. None of the keys in that day's authorization can ever count for your identity again.",
    "To stop the key, sign a new authorization without it. On the validator's page, open Keys and choose Stop a lost computer's key. The computer with that key becomes a Watcher again.",
    "A stopped key can't sign any new day. A copy someone kept could still sign a past day a second time, up to two years back. That can exclude your identity once at most, and it never touches your NFTs or funds.",
    "Its password sits in a file beside it, so the validator starts by itself. Anyone who uses your computer could copy the key. Keep access to the computer private.",
    "6529 never asks for your key, and the validator never sends it anywhere."]]],
  // Any wallet of the account may authorize keys (P53 §5.3, VA4), so one
  // stolen wallet can replace them. A wallet authorizes keys for its own
  // account alone, signed by itself, whatever the identity's rules
  // (chain-exec consensus/auth.rs checks 4 and 6, :15-16, :631-646), and
  // can't take a key another account names (:757-772); under rules from
  // rule version 12 only the wallet they name counts (roster.rs
  // cid_verdict), which a wallet the rules let act alone can name. From the identity switch TDH groups
  // wallets by the chain's membership, not 6529.io's consolidations, and
  // without signing rules any wallet takes itself out of its identity, and
  // from rule version 11 the identity control rule has the long-standing
  // wallets add or remove another wallet or set the first rules: signed
  // by more than half of them it applies at once, else it waits the
  // member-change delay and any long-standing wallet can cancel it
  // (chain-tx control.rs:8-21, chain-exec control.rs:1-28). This page
  // can't remove another wallet without rules yet, so the holder's
  // wallets leave, and after the rejoin wait (a day) start a new
  // identity. Under rule version 9's signing rules a member removes
  // another wallet. docs/keys.md says "the validator's page" where this
  // page says "this page" (STEP_INTRO). What the
  // rules do for the validator, without them and with them, is chain.js
  // VALIDATOR_COVER (0.31.1, rule version 12), and with rules the stolen wallet goes by
  // Identity's Remove a wallet. The same words as docs/keys.md.
  ["If someone gets a wallet in your identity", [
    "Without signing rules, a thief with one of your wallets can replace your validator's keys with their own. Then they can make a key sign twice, which stops your identity counting for 30 days or more. With signing rules, a thief can do that only with the wallet whose validator stands for your identity, or with a wallet that can change your rules by itself. Keys another wallet authorizes don't count for it. They can't move the NFTs in your other wallets.",
    VALIDATOR_COVER_IN_GUIDE,
    "Your wallets form one identity on the 6529 chain. Without signing rules, any wallet can take itself out, but only your long-standing wallets can add or remove other wallets or set your first signing rules. While the stolen wallet stays in, the thief can move the identity's balance, change its handle and edit it. They can rate others in its name, set and revoke its delegations, and let other keys sign for it. If the stolen wallet is long-standing, they can also start adding or removing wallets or setting signing rules. Such a change waits 7 days unless more than half of your long-standing wallets sign it, and any long-standing wallet can cancel it while it waits. If the stolen wallet is your only long-standing wallet, its changes apply at once. A long-standing wallet can also remove, at once, a wallet added in the past 7 days without more than half of your long-standing wallets signing. A change to a consolidation cannot move a wallet between identities.",
    STEP_INTRO("this page"),
    ["Today, move the NFTs out of the stolen wallet into a wallet the thief doesn't have. The thief can move them too, so be first.", LEAVE_STEPS.dated, LEAVE_TODAY, "The old identity keeps its handle, its balance and the rest.", "A day after they leave, one of your wallets can start a new identity, and the others can join it.", "Then make a new key on each of your computers, and authorize the new keys from a wallet in your new identity.", "Don't authorize the old keys again: the thief can keep listing them, and a key that two identities list counts for neither."]]],
  ["6529 can't sign with your key", ["The validator makes the key on your computer from random numbers, and 6529 never has a copy. Only a wallet in your identity can authorize a key to sign for it."]],
];

// /keys/how: the ten answers, reachable from Keys, Settings, Help and
// each setup step. Headings say what each part tells (B72: questions as
// headings), and the way back to Keys is the eyebrow.
export function keysHow(S) {
  const st = S.status;
  const pending = st && (st.setup_pending || []);
  const back = pending && pending.includes("KEY") ? "/setup/key" : pending && pending.includes("GRANT") ? "/setup/authorize" : null;
  const answer = (b) => (Array.isArray(b) ? h("ul.list.tight.mt8", b.map((x) => h("li", icon("dot", "g dim"), h("span", tr(x))))) : h("p.small.mt8", tr(b)));
  const main = mainOf(page(h("span.label", h("a.crumblink", { href: "/keys", "data-nav": "" }, tr("Keys")), " · How keys work"), tr("Your validator key."), "The key that signs for your identity each day, and what to do if a computer is lost."),
    // Each answer a closed fold under its heading (969 words in the open); the words stay docs/keys.md's.
    h("section.split", h("div", keyFaq(S).map(([q, blocks], i) => h(`details.card.faq.foldcard${i ? ".mt12" : ""}`, { "data-key": `faq:${i}` }, h("summary", h("h2.h3", tr(q))), h("div.mt8", blocks.map(answer))))),
      h("aside",
        back ? h("div.card", h("span.label", tr("Setting up")), h("a.small", { href: back, "data-nav": "" }, tr("Back to setup "), icon("arrow", "g"))) : null,
        h(`div.card${back ? ".mt16" : ""}`, h("span.label", tr("If a computer is lost")), h("p.small", tr("Stop its key with one signature from your wallet. The lost key can't move your NFTs or funds in the meantime.")), h("a.small", { href: "/keys/stop", "data-nav": "" }, tr("Stop a lost computer's key "), icon("arrow", "g"))),
        // Another account, here and not under Keys' buttons (it read as signing for someone else).
        // "is my second wallet another account?".
        back ? null : h("div.card.mt16", h("span.label", tr("A different 6529 identity")), h("p.small", tr("Most holders never need this. A second wallet in your identity is the same identity.")), h("a.small", { href: "/keys/move", "data-nav": "" }, tr("Use this computer for a different 6529 identity "), icon("arrow", "g"))))));
  return { top: { on: "keys" }, main, tab: "keys", title: tr("How keys work") };
}

// ---------------------------------------------------------------- Help (§5.14)
// How to reach the validator from a terminal on this system (B52:
// "i have no idea where the validator actually is on my PC"): PowerShell on
// Windows, with the program's full path until the installer puts it on the
// PATH, and Terminal elsewhere, as the validator's account where the
// package installs it as a service.
export function terminalWays(S, O) {
  const su = S.setup || {};
  const pl = su.places || {};
  const st = S.status;
  // One separator style, as the certificate's commands have it.
  const dir = normPath((st && st.cli_data_dir) || pl.data_dir || null);
  if (O.os === "win") {
    // The .msi puts its folder on the PATH (packaging/windows/validator.wxs),
    // so `validator` alone runs it; a program elsewhere (an archive, a build)
    // runs by its path.
    const installed = !pl.program || /\\6529 Validator\\validator\.exe$/i.test(pl.program);
    const exe = installed ? "validator" : `& "${pl.program}"`;
    // status, open, pause, resume, cert export, verify cert and service find
    // the installed validator's folder by themselves (validator's
    // common::found_data_dir); the node names a folder they would not find
    // (StatusSnapshot.cli_data_dir). `grant` reads only the folder it is
    // given (common::data_dir), so its commands always name it.
    const named = st && st.cli_data_dir;
    const own = dir || "C:\\ProgramData\\6529-validator";
    return {
      how: "Open PowerShell as Administrator: Start menu, type PowerShell, right-click, Run as administrator.",
      downloads: true,
      cmd: (args) => `${exe} ${args}${named ? ` --data-dir ${shellWord(named)}` : ""}`,
      // PowerShell as Administrator starts in C:\Windows\System32, so every
      // file a command writes or reads is named in the Downloads folder
      // (PowerShell fills in $HOME; the program gets the whole path).
      grant: (line) => {
        const m = /^validator (.*) --(out|signature-file) (\S+)$/.exec(line);
        const body = m ? `${m[1]} --${m[2]} ${downloads(m[3])}` : line.replace(/^validator /, "");
        return `${exe} ${body} --data-dir ${shellWord(own)}`;
      },
      cert: (c) => ({
        ...c,
        exportCmd: `${c.exportCmd} --out-dir ${downloads()}`,
        // The files are named by their date (verify.rs: certificate-2026-11-14.ce).
        verify: c.verify.replace(/\b(?:certificate|roster|grants)-[\d-]+\.ce\b/g, (f) => downloads(f)),
        full: c.full.replace(/\bcertificate-[\d-]+\.ce\b/, (f) => downloads(f)),
      }),
    };
  }
  const unix = O.os === "linux" || O.os === "pi";
  const dd = dir ? ` --data-dir ${shellWord(dir)}` : "";
  // On Linux the validator is the service's (the .deb, `validator service
  // install`): its folder, /var/lib/6529-validator, is the account
  // validator6529's alone, so its commands run as that account. The
  // service refuses a folder under /home or /root, so a folder there is
  // the holder's own validator (the AppImage), which runs as the holder.
  const service = unix && !isTest(S) && !(dir && /^\/(home|root)\//.test(dir));
  const flag = ` --data-dir ${shellWord(dir || "/var/lib/6529-validator")}`;
  return {
    how: O.os === "mac" ? tr("Open Terminal: Applications › Utilities › Terminal.") : tr("Open a terminal on the validator."),
    service,
    cmd: (args) => (service ? `sudo -u validator6529 validator ${args}${dd}` : `validator ${args}${dd}`),
    // `grant` reads only the folder it is given (common::data_dir), so it
    // names the service's. The service's account may not write the
    // holder's folder or read a file in it (B57): the typed data comes out
    // on standard output (`--out -`) and the signature goes in on standard
    // input (`--signature-file -`), and the holder's own shell saves and
    // reads the files.
    grant: (line) => {
      const named = st && st.cli_data_dir;
      if (!service) return named ? `${line} --data-dir ${shellWord(named)}` : line;
      const m = /^validator (.*) --(out|signature-file) (\S+)$/.exec(line);
      if (!m) return `sudo -u validator6529 ${line}${flag}`;
      return `sudo -u validator6529 validator ${m[1]}${flag} --${m[2]} - ${m[2] === "out" ? ">" : "<"} ${m[3]}`;
    },
    // The certificate's files the same way: the export as a tar archive
    // on standard output, which tar unpacks in the holder's folder; the
    // check against this validator's own data reads the certificate on
    // standard input. The plain check needs no data and runs as the holder.
    cert: (c, day) => (service
      ? { ...c, dirPlaceholder: false,
        exportCmd: `sudo -u validator6529 validator cert export ${isoDate(day)}${flag} --out - | tar -xf -`,
        full: `sudo -u validator6529 validator verify cert - --full${flag} < certificate-${isoDate(day)}.ce` }
      : c),
  };
}

// A file in the Downloads folder, for PowerShell ($HOME is the folder of
// the account it runs as); the folder itself without a name.
const downloads = (name) => `"$HOME\\Downloads${name ? `\\${name}` : ""}"`;

// When to use the app and when the terminal, word for word.
export const TERMINAL_LINE = "The app does everything a holder needs. The terminal is for servers without a screen, in a data center or the cloud, and for people who prefer it.";

// "Do it from a terminal" on a screen: a link to the commands, never the
// commands themselves.
function terminalLink(summary) {
  return h("details.ways.mt16", h("summary", summary),
    h("p.small.mt8", tr("The terminal commands for this computer are in "), h("a", { href: "/settings#advanced", "data-nav": "" }, tr("Settings, under Advanced")), "."));
}

// Settings › Advanced: using a terminal. Every command the screens point to,
// in this system's shell (terminalWays: PowerShell on Windows, Terminal and
// the validator's account elsewhere).
export function advancedCard(S, O, port) {
  const st = S.status;
  const T = terminalWays(S, O);
  const unix = O.os === "linux" || O.os === "pi";
  const test = isTest(S);
  const me = st && st.keys[0];
  const g = latestGrant(S);
  const grant = grantCommands(S, { codes: me ? [keyCode(me.key.pubkey)] : [] });
  const revoke = grantCommands(S, { account: g && g.account, revoke: true });
  // The day to check: the one whose certificate page sent the holder here,
  // else the latest final day.
  const net = S.network || {};
  // Only a day with a final certificate (the evening
  // before day one offered to check Fri 30 Oct, which has none).
  const day = S.certDay || net.latest_final_day || null;
  const cert = day != null ? T.cert(certCommands(S, day), day) : null;
  const sub = (label) => h("p.label.mt16", tr(label));
  // Stopping the service (`validator service stop|start`, which finds its
  // folder by itself): as an administrator on Windows, as root on Linux.
  // The Mac app's own background item has no command: its menu stops it.
  const svc = test ? null : O.os === "win" ? (w) => T.cmd(`service ${w}`) : unix ? (w) => `sudo validator service ${w}` : null;
  return h("div.card.mt20", { id: "advanced" }, h("span.label", tr("Advanced")),
    h("p.small", tr(TERMINAL_LINE)),
    h("p.cap.mt8", T.how),
    sub("How it is doing"),
    cmdline(tr("Status, as Today shows it:"), T.cmd("status")),
    cmdline(tr("A one-time link to this page, for another browser:"), T.cmd("open --print")),
    sub("Signing"),
    cmdline(tr("Pause signing:"), T.cmd("pause")),
    cmdline(tr("Resume signing:"), T.cmd("resume")),
    svc ? [cmdline(tr("Stop the validator service, until you start it again:"), svc("stop")), cmdline(tr("Start it:"), svc("start"))] : null,
    sub("Your authorization"),
    cmdline(tr("Save the message for your wallet:"), T.grant(grant.draft)),
    cmdline(tr("Bring back its signature:"), T.grant(grant.import)),
    // Every key, said so: Uninstall's terminal way leads here (rc.20).
    cmdline(tr("Stop every key of your identity (an authorization with none):"), T.grant(revoke.draft)),
    // No colon joins ("in Downloads or in System32?").
    T.service ? h("p.cap", tr`${"grant.json"} and ${"sig.txt"} stay in your own folder. Your shell writes and reads them, because the validator's account can't.`) : null,
    // Where the files go, without the why (robot words).
    T.downloads ? h("p.cap", tr("These commands save their files in your Downloads folder.")) : null,
    grant.known ? null : h("p.cap", "Put your wallet's full address where it says 0xYOUR_WALLET."),
    cert ? [sub(`Check the certificate of ${dayDate(day)}`),
      // Why a day has a number ("days have numbers?").
      // What the number counts (day 14 on the
      // certificate, 20770 here).
      // The day's number said as a fact, no arithmetic (
      // "days since 1 Jan 1970" read as robot talk).
      // The commands take the day by its date (views.js certCommands), so
      // no day number ("days have numbers?").
      cmdline(tr`On ${O.this}, write it to files with the day's list of identities and their authorizations.`, cert.exportCmd),
      cert.dirPlaceholder ? h("p.cap", tr`DIR: the data folder this test validator runs with (its ${"--data-dir"}).`) : null,
      cmdline(tr("Then, here or on any computer with the validator program (it prints “Result: valid.”):"), cert.verify),
      cmdline(tr`Or, on ${O.this}, rebuild the list and the result from its own data:`, cert.full),
      T.service ? h("p.cap", "tar unpacks the files in your own folder, and your shell hands the certificate back with <.") : null,
      T.downloads ? h("p.cap", tr("The files go in your Downloads folder.")) : null] : null,
    unix ? [sub("From a computer with no screen"),
      cmdline(tr("On your laptop:"), `ssh -L ${port || "PORT"}:127.0.0.1:${port || "PORT"} you@the-validator`),
      cmdline(tr("Then on the validator, and open the link it prints in your laptop's browser:"), T.cmd("open --print")),
      h("p.cap", "Put the validator's user and address where it says you@the-validator.")] : null,
    test || O.os === "mac" ? null : [sub("Remove it"), O.os === "win"
      ? [cmdline(tr("For a validator you installed from a terminal, after stopping this computer's key, as an administrator:"), T.cmd("service uninstall")), h("p.cap", tr("An installed 6529 Validator is removed in Windows Settings › Apps instead, which removes its service too."))]
      : cmdline(tr("After stopping this computer's key:"), "sudo apt purge 6529-validator")]);
}

// Help (§5.14) lives in explain.js with its topic pages (B75);
// this file forwards it for the callers that import it from here.
export { help } from "./explain.js";
