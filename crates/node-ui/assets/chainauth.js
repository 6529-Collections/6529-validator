import { language, tr } from "./language.js";
// The chain authorization (rc.16): one more wallet signature, separate
// from the daily grant, that names this wallet's validator keys for the
// 6529 chain's blocks and block votes (P61 8.1).
// The node drafts it and signs each key's possession
// proof itself; the holder's wallet signs the message once; the node sends
// it, again by itself after a missed day, and follows it into a roster.
// Each wallet authorizes for its share of the account's TDH (P61 8.1:
// floor(identityTDH x walletTDH / the cluster's walletTDH sum)), with its
// own key.

import { h, icon, btn, howBox, nothingToDo, dayDate, here, getJson, postJson, appTalks, keyCode, timeMs } from "./lib.js";
import { keycode } from "./picture.js";
import { machine, latestGrant, updateView } from "./views.js";
import { discover, foundWallets, sessionLink, linkButton } from "./grant.js";
import { layout } from "./send.js";
import { BALANCE_TAB } from "./nav.js";
import { AUTH_PURPOSE, checkAuthDraft, keysWord, isAddress, validatorCover, coverWith } from "./chain.js";

// Who asks, as the wallet shows it: this page's own host (grant.js does the same).
const host = () => location.hostname || String(location.host || "").replace(/:\d+$/, "");
const local = () => /^(127\.0\.0\.1|localhost|\[::1\])$/.test(host());
const short = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a);
const tdh = (n) => Number(n || 0).toLocaleString("en-US");
const cur = (S) => (S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const flow = (S) => S.cauth || (S.cauth = { wallet: null, account: null, phase: "idle", info: null, msg: null, req: 0, done: null, draftKeys: null, again: false });
// rc.16 offers no chain signature: a validator joins the chain after T0 in
// the next release, which uses its daily grant with no click
// (11 Nov). The signing flow stays for that release, off here;
// the page tests turn it on to keep it working, and the shots through
// window.__chainSigning, set before the page loads.
// CHAIN_SIGNING is the shipped switch: the wallet's own chain signature,
// its draft (POST /api/v1/chain/authorization/draft) and its submit (POST
// /api/v1/chain/authorization). It stays off while the node answers both
// with Unavailable (chain-api draft_authorization, submit_authorization):
// keys are authorized by the daily grant, in setup or on Keys, and no page
// offers the signature. Two hooks also turn it on, never in a shipped
// page: window.__chainSigning below, which only the screenshot tools set
// before the page loads, and setChainSigning, which only the page tests
// call. Turn it on for real here, once both routes answer, and drop
// tools/chainauthoff29.test.mjs, which holds it off.
const CHAIN_SIGNING = false;
let SIGNING = CHAIN_SIGNING || (typeof window !== "undefined" && window.__chainSigning === true);
export const setChainSigning = (on) => { SIGNING = !!on; };
export const chainSigning = () => SIGNING;
// Joining by itself, apart from the wallet's own chain signature above,
// which stays off: from this release the node sends its daily grant (AUTH
// kind 2) and, after a lapse, its own key's rejoin (kind 3) under rule
// version 2's join rules, the chain's rule version 2 or later on $fake6529
// (GET /chain `rule_version`, and `pending` for the day it starts). null
// while they neither run nor are coming (rule version 1 alone, or $6529
// after the switch), and while the chain is off or stopped here, where
// nothing sends: the next update joins it then. Else { day }: the day they
// start, null once they run. A node with no read of its chain yet reads
// rule version 1 and its pending changes from the first slot, so a day
// already come counts as running. And only once the chain has applied a
// TDH day (GET /chain `finalized.tdh_day` above 0): before that the chain
// refuses every join and rejoin (AUTH_NO_TDH), so the next update joins
// it, and the words turn to "by itself" once a day applies.
export const tdhApplied = (S) => {
  const f = S && S.chain && S.chain.finalized;
  return !!f && Number(f.tdh_day) > 0;
};
// The join rules alone, running or coming, TDH day or not: what the
// roster's facts mean follows them (cantRejoin, inLine, rejoinNoVote: a
// key whose votes never reached the chain can't rejoin by itself, a day
// applied or not).
export const joinRules = (S) => {
  const c = S && S.chain;
  if (!c || !c.currency || !c.currency.test || c.state === "off" || c.state === "stopped") return null;
  if (Number(c.rule_version) >= 2) return { day: null };
  const p = (c.pending || []).find((x) => Number(x.rule_version) >= 2);
  if (!p) return null;
  const today = Math.floor(((c.head && c.head.time) || Date.now()) / 86400000);
  return p.day <= today ? { day: null } : { day: p.day };
};
// Joining by itself: under the join rules once a TDH day has applied, or,
// before, at the chain's switch to TDH days where it names one
// (switchWords), the words then naming the switch.
export const selfJoin = (S) => (tdhApplied(S) ? joinRules(S) : switchWords(S) ? { day: null, atSwitch: true } : null);
// Before the chain applies a TDH day, from rc.21 (GET /chain `tdh_days`):
// the chain starts taking in TDH days at one time, its switch, and this
// release is already installed, so the words name the switch rather than
// an update. The date shows only when this computer can follow then
// (`follows` true); unknown yet, no date; a computer that can't
// (`follows` false) joins with a later release. Once the switch time has
// come and no day has applied yet, the first day is what it waits for.
// null where the chain names no switch (it takes days at once), under no
// join rules, or once a day has applied.
export const switchWords = (S) => {
  const c = S && S.chain;
  const t = c && c.tdh_days;
  if (tdhApplied(S) || !t || t.from_ms == null || t.follows === false || !joinRules(S)) return null;
  const now = (c.head && c.head.time) || Date.now();
  if (now >= t.from_ms) return "once the chain applies its first TDH day";
  if (t.follows !== true) return "when the chain starts taking in TDH days";
  const day = Math.floor(t.from_ms / 86400000);
  const at = new Date(t.from_ms).toISOString().slice(11, 16);
  return tr`when the chain starts taking in TDH days, on ${dayDate(day)} about ${at} UTC unless it's called off`;
};
// What a key whose votes never reached the chain since it joined does
// next: once a TDH day applies, a new daily authorization brings it back;
// before that the chain refuses that too, so only its connection.
export const notVotingNext = (S) => (tdhApplied(S)
  ? tr("Once it's online and connected to other validators, authorize it again on Keys.")
  : tr("Check that it's online and connected to other validators."));
// How it joins: "by itself", "by itself from Tue 17 Nov", or "with the
// next update"; `them` for several keys.
export const joinsWhen = (S, them) => {
  const w = switchWords(S);
  if (w) return `${them ? "by themselves" : "by itself"} ${w}`;
  const j = selfJoin(S);
  if (!j) return "with the next update";
  const by = them ? "by themselves" : "by itself";
  return j.day == null ? by : tr`${by} from ${dayDate(j.day)}`;
};
// This computer online and following the chain (GET /chain `state`):
// live, its blocks not final, or catching up. Anywhere else it can't tell.
const following = (S) => !!(S && S.chain) && ["live", "stalled", "catching_up"].includes(S.chain.state);
// How a lapsed validator comes back by itself, as a sentence
// (15 Nov): "It rejoins by itself once it's back online
// and up to date.", or from the join rules' day. Said once, in the form
// true now: while this computer follows the
// chain it is online, so only "once it's up to date"; `anywhere` (Help)
// keeps the full sentence. Before the chain applies a TDH day nothing
// rejoins by itself (tdhApplied): the next update brings it back.
export const rejoinsLine = (S, many, anywhere) => {
  const w = switchWords(S);
  if (w) return `${many ? tr("They rejoin the chain by themselves") : tr("It rejoins the chain by itself")} ${w}.`;
  if (!tdhApplied(S)) return tr`${many ? tr("They rejoin") : tr("It rejoins")} the chain with the next update.`;
  const j = selfJoin(S);
  const [it, s, by, back] = many ? ["they", "", "by themselves", "they're"] : ["it", "s", "by itself", "it's"];
  const tail = `${it} rejoin${s} ${by} once ${back} ${!anywhere && following(S) ? "" : "back online and "}up to date.`;
  if (j && j.day != null) return tr`From ${dayDate(j.day)} ${tail}`;
  return `${tail[0].toUpperCase()}${tail.slice(1)}`;
};
// Registered for the daily network: this computer's key counts there, or the
// node holds a grant for the account (the TDH side's own state).
export const dailyRegistered = (S) => {
  const me = S.status && S.status.keys && S.status.keys[0];
  return !!(me && me.granted_for) || !!latestGrant(S);
};
// "Nothing to do." holds while updates install by themselves (the default);
// with them off, the holder installs the next one.
export const updatesThemselves = (S) => { const u = updateView(S); return !(u && u.auto && u.auto.on === false); };
export const waitLine = (S) => (updatesThemselves(S) ? nothingToDo() : h("p.nothing", icon("info", "g"), h("span", tr("Install the next update when it's out."))));
// The holder took the account off the chain: its latest authorization names
// no keys (an empty-keys AUTH), which the node answers as state "left"
// (node-api AuthorizationState::Left). It stays off until the wallet signs
// again, unlike a lapse, which the next release brings back by itself.
export const leftByChoice = (V) => !!V && V.state === "left";
// The next release's rejoin by the node's own key (rule version 2, kind 3):
// a validator that rejoined and lapsed again with no vote since, from the
// roster run (RosterRun.rejoined_day).
export const rejoinNoVote = (R) => !!R && !R.on && R.rejoined_day != null && (R.last_vote_day == null || R.last_vote_day < R.rejoined_day);
// Off the roster and off the chain's list, with no vote counted since it
// last joined (the roster run's listed and voted_since_joined): its own
// key's rejoin needs one (rule version 2's kind 3), so it can't rejoin by
// itself; a new daily authorization joins it again. A genesis seat that
// never voted reads so too. (An account that joined by a chain
// authorization of its own needs one again instead: none can be signed
// while the chain signing page is off, and the page can't tell the two
// apart yet.)
export const cantRejoin = (R) => !!R && !R.on && R.listed === false && R.voted_since_joined === false;
// Off the roster, back on the chain's list with no vote yet: it has just
// joined or rejoined, and is in line for the next daily roster.
export const inLine = (R) => !!R && !R.on && R.listed === true && R.voted_since_joined === false;
// In plain words, as Help says the list's fix (14 Nov: no
// "roster"): the chain fixes each day's validators at 22:00 UTC the day
// before.
export const IN_LINE_KEY = "is back in line to validate. The chain fixes each day's validators at 22:00 UTC the day before.";
export const IN_LINE = `It ${IN_LINE_KEY}`;
// The wallet whose authorization this computer shows first: GET
// /api/v1/chain/me's `wallet`, else the account the node's awards are for,
// until that call is everywhere (11 Nov).
export const myWallet = (S) => (S.chainMe && S.chainMe.wallet) || (S.awards && S.awards.account) || null;
// The authorization signs the chain's NETWORK_ID: until a release announces
// one (ChainView.network_id null) there is nothing to sign for, and the
// node refuses drafts. A first roster with holders opens before entry 0,
// so its first day may not be set yet (11 Nov).
export const notOpen = (S) => !!(S.chain && S.chain.state === "before_start" && !S.chain.network_id);
// The wallet's authorization asked for and not yet answered: the page
// shows neither the first signature nor a status until it is.
export const authPending = (S) => S.chainAuth === undefined && !(S.chainMe !== undefined && S.awards !== undefined && !myWallet(S));
// GET /api/v1/chain/authorization into the page's state, for app.js's first
// read and each one after. Only a 404 means "no authorization". Any other
// failure, the engine's 503 while it has no read yet among them (C2), leaves
// it unread: the page shows "Reading the 6529 chain.", never a first
// signature, and asks again every 5 s (cut gate check 17,
// tools/cutgate16.test.mjs).
export const authUrl = (w) => `/api/v1/chain/authorization?wallet=${w}`;
export const authRead = (S, v) => { S.chainAuth = v; S.chainAuthUnknown = false; };
export const authFailed = (S, e) => { if (e && e.status === 404) { S.chainAuth = null; S.chainAuthUnknown = false; } else S.chainAuthUnknown = true; };
export const authEvery = (S) => (S.chainAuthUnknown ? 5000 : 30000);
export const readAuth = (S, w) => getJson(authUrl(w)).then((v) => authRead(S, v), (e) => authFailed(S, e));
// Whether the keys the chain names for the wallet include this computer's.
const namesMine = (S, V) => ((V && V.keys) || []).some((k) => (!k.status || k.status === "named") && mine(S).some((p) => p.toLowerCase() === String(k.pubkey).toLowerCase()));
const sameWallet = (a, b) => !!a && !!b && String(a).toLowerCase() === String(b).toLowerCase();
// The states in which the chain holds the account's authorization, its keys
// NAMED and DROPPED (chain-api authorization.rs seated_view).
const SEATED = ["in_block", "in_roster", "left_roster"];
// The chain's own record of which key holds the account's seat (rc.24; the
// wave, 17 Nov: Account said "Your validator joins the chain by itself" for
// an account on the chain since 20770, its named key voting). Read from what
// the page already has: GET /chain/me, each of this computer's keys with
// the wallet whose chain authorization names it, and GET
// /chain/authorization for the wallet, its keys NAMED and DROPPED.
// { mine: true, wallet } when the chain names one of this computer's keys;
// { mine: false, wallet, from, joins } when it names only other keys for
// the account and this computer's key holds a newer daily grant of it
// (grantKey): a reinstalled computer whose old key the chain still names,
// or a second computer. Its node sends that grant as an AUTH kind 2
// (chain-node driver/joiner.rs): the chain then names the grant's keys, so
// this key takes the seat over, or joins it beside the other computer's
// where the grant names both (`joins`: its share below the whole). `from`:
// the day the grant counts from, while that is still to come. null while
// the page can't tell, and otherwise.
export function chainSeat(S) {
  const me = S && S.chainMe && (S.chainMe.keys || []).find((k) => k && k.wallet);
  if (me) return { mine: true, wallet: me.wallet };
  // the node's own reading of the same record: a signer's key is named
  const a = S && S.awards;
  if (a && a.role === "signer" && a.account) return { mine: true, wallet: a.account };
  const V = S && S.chainAuth;
  if (!V || !V.wallet || !SEATED.includes(V.state) || !namedKeys(V).length || !mine(S).length) return null;
  if (namesMine(S, V)) return { mine: true, wallet: V.wallet };
  const k = grantKey(S, V);
  if (!k) return null;
  const later = k.standing === STANDING_LATER && !sameWallet(k.granted_for, V.wallet);
  const sh = keyShare(S, k);
  return { mine: false, wallet: V.wallet, from: later && k.counts_from_day != null ? k.counts_from_day : null, joins: sh != null && sh < SHARE_WHOLE };
}
// KeyView.standing (node-api status.rs STANDING_LATER): authorized, counting
// from a later day (`counts_from_day`).
const STANDING_LATER = "AUTHORIZED_LATER";
// A key's share of the account when it is the only key (P53: shares of
// 10,000).
const SHARE_WHOLE = 10000;
// This computer's key whose daily grant the node sends for the account V
// holds (joiner.rs): one that holds the account's grant today (KeyView
// `granted_for`), or, the day after a reinstall, one whose new grant counts
// from a later day (`standing` AUTHORIZED_LATER, `authorized_by` the
// wallet). Only a grant newer than the chain's record (KeyView
// `auth_version` above V's), as the joiner sends; unknown either side, as
// from a node before the fields, counts as newer.
function grantKey(S, V) {
  const keys = (S.status && S.status.keys) || [];
  const newer = (k) => k.auth_version == null || V.auth_version == null || Number(k.auth_version) > Number(V.auth_version);
  return keys.find((k) => sameWallet(k.granted_for, V.wallet) && newer(k))
    || keys.find((k) => k.standing === STANDING_LATER && sameWallet(k.authorized_by, V.wallet) && newer(k))
    || null;
}
// The key's share in the grant behind its standing: that grant's own list
// (KeysView grants, matched by wallet and authVersion), else KeyView
// `share` (its share in today's grant). null when neither says.
function keyShare(S, k) {
  const id = String((k.key && k.key.key_id) || "").toLowerCase();
  const w = k.authorized_by || k.granted_for;
  const g = ((S.keys && S.keys.grants) || []).find((x) => x && sameWallet(x.account, w) && k.auth_version != null && Number(x.auth_version) === Number(k.auth_version));
  const e = g && id ? (g.keys || []).find((x) => Array.isArray(x) && String(x[0]).toLowerCase() === id) : null;
  if (e) return Number(e[1]);
  return k.share != null ? Number(k.share) : null;
}
// The wallet's authorization asked for and not answered yet, or its read
// failed (the engine's 503 and the like; app.js asks again every 5 s):
// unknown, which is never "no authorization". Account and Send then say
// they are reading the chain, as this page does (authPending), never
// "joins the chain" for an account the chain may seat.
export const authUnknown = (S) => !!S && (S.chainAuthUnknown === true || (S.chainAuth === undefined && !!S.chainAuthAsked));
// An awards view (GET /awards) of the account the chain seats: a watcher's
// figures are then the account's, as Account and Send show them.
export const seatedAccount = (S, a) => { const seat = chainSeat(S); return !!a && !!seat && sameWallet(a.account, seat.wallet); };
// The seat on another computer's key, said as a headline (8 words) and in
// a line (18 Nov: "Your account's chain seat is on
// another computer's key; this computer takes it over by itself once it
// follows the chain").
export const ON_CHAIN = "Your validator is on the chain.";
export const SEAT_H1 = "Your identity's chain seat is on another computer.";
const SEAT_KEY = "Your identity's chain seat is on another computer's key.";
// How this computer takes the seat over: by itself with its daily grant,
// only while it follows the chain and once the chain has applied a TDH day
// (selfJoin); before that day as joining is said (switchWords); under no
// join rules, the next update. While it follows the chain here (live, or
// its blocks not final), the condition goes, as rejoinsLine drops "back
// online"; catching up, it doesn't follow yet.
// Where the grant names this key beside the other computer's (the second
// computer's "Keep it, and add this computer", grant.js), it joins the
// seat. From the grant's day where that is still to come (the day after a
// reinstall), or the join rules' day, the later.
export const takesOver = (S, seat = chainSeat(S)) => {
  const verb = seat && seat.joins ? "joins it" : "takes it over";
  const w = switchWords(S);
  if (w) return `This computer ${verb} by itself ${w}.`;
  const j = selfJoin(S);
  if (!j) return `This computer ${verb} with the next update.`;
  const today = Math.floor(((S.chain.head && S.chain.head.time) || Date.now()) / 86400000);
  const from = Math.max(j.day != null ? j.day : 0, seat && seat.from != null && seat.from > today ? seat.from : 0) || null;
  const tail = ["live", "stalled"].includes(S.chain.state) ? "" : " once it follows the chain";
  return from != null ? `From ${dayDate(from)} this computer ${verb} by itself${tail}.` : `This computer ${verb} by itself${tail}.`;
};
export const seatLine = (S) => `${SEAT_KEY} ${takesOver(S)}`;
// The seat on another computer's key, where the account's authorization
// view is V's: the words that replace "validating" for this computer.
export const seatElsewhere = (S, V) => {
  const seat = chainSeat(S);
  return !SIGNING && !!seat && !seat.mine && !!V && SEATED.includes(V.state) && sameWallet(seat.wallet, V.wallet);
};
// A time the node gives in ms, as the page writes one: "Thu 19 Nov, 22:00 UTC".
const at = (ms) => `${dayDate(Math.floor(ms / 86400000))}, ${here(Math.floor(ms / 1000))}`;
// The same, in a sentence: "Thu 19 Nov at 22:00 UTC".
const onAt = (ms) => `${dayDate(Math.floor(ms / 86400000))} at ${here(Math.floor(ms / 1000))}`;
// When the chain starts, from its genesis's T0 (ChainView.start_time):
// "Fri 13 Nov at 11:00 UTC"; the day alone from a node before the field;
// null with no first day. Every holder reads it for hours before T0.
export const startsAt = (c) => (!c ? null : c.start_time != null ? onAt(c.start_time) : c.start_day != null ? dayDate(c.start_day) : null);
// The first roster's day as a sentence's end, with T0's time while the
// chain hasn't started and the day is its first: "Fri 13 Nov at 11:00 UTC".
const firstFrom = (c, day) => (c && c.state === "before_start" && c.start_time != null && day === c.start_day ? onAt(c.start_time) : dayDate(day));
// The node's answer for a wallet (GET /api/v1/chain/authorization, the
// chain node's route): its own TDH, its consolidated
// wallets, and the keys the chain names for it.
// What counts is the account's TDH, the identity's (chosen for
// rule version 1; spec 8.1 "The weight is the identity's"): the
// node's `counted`, the weight the chain stored for a seated account, and
// null for one it hasn't seated (C2). A wallet's own `wallet_tdh` is
// information only, so a wallet with none of its own still signs for an
// account that has TDH. No TDH at all reaches the page as 0x2C16's words
// or a genesis left_out (zero_weight, no_leaf), never as counted "0".
const walletTdh = (info) => (info && info.tdh ? info.tdh.counted ?? null : null);
const otherWallets = (info) => (info && info.other_wallets) || [];
const namedKeys = (info) => ((info && info.keys) || []).filter((k) => !k.status || k.status === "named");
// An answer the page can sign from: the keys as a list (empty when the chain
// names none) and the wallet's TDH. A null or missing field is unknown
// (API-SAMPLES), which is the same as no answer.
// The TDH may be unknown (null) while the node can't read it yet: signing
// goes on, and the chain checks it when it applies the authorization.
const readable = (info) => !!info && typeof info === "object" && Array.isArray(info.keys) && !!info.tdh;

// This computer's keys, as the status lists them: what the message must name.
const mine = (S) => ((S.status && S.status.keys) || []).map((k) => k.key && k.key.pubkey).filter(Boolean);

export function chainAuthPage(S, A) {
  const top = { on: "keys", crumb: tr("The 6529 chain") };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: "keys", title: tr("The 6529 chain") });
  // Where the validator stands and the steps to authorize it, with what
  // an identity's signing rules leave out under them (0.31.1, the safety
  // auditor: chain.js VALIDATOR_COVER), as the chain's rule version has it
  // (validatorCover).
  const page = (...kids) => wrap(...kids, h("div.fnote.covernote.mt24", icon("info", "g"), h("span", coverWith(h, validatorCover(S.chain)))));
  const G = flow(S);
  if (G.done) return page(status(S, A, latest(S, G.done)));
  // What the node already has for this computer's wallet, which a reload
  // shows again, until the holder chooses to sign again.
  const V = S.chainAuth;
  // not read yet, or the node's 503 while it has no read (app.js asks again
  // every 5 s): never a first signature
  if (!G.wallet && authPending(S)) return wrap(h("div", { "data-answer": "" }, eyebrow(), h("h1.h1", tr("Reading the 6529 chain."))));
  if (!G.again && V && V.wallet && V.state && V.state !== "none") return page(status(S, A, V));
  // left out of the first roster: its reason, never a signature (the next
  // update seats it by itself once the reason is gone)
  if (leftOut(S) || (!SIGNING && !notOpen(S))) return page(joinLater(S));
  if (notOpen(S)) return wrap([h("div", { "data-answer": "" }, eyebrow(), h("h1.h1.mb12", tr("Signing for the chain isn't open yet.")),
    h("p.lede", tr("It opens when a release announces the 6529 chain. This page then shows the day it starts.")),
    nothingToDo(tr("Daily TDH signing goes on as before."))),
  h("div.btns.mt24", btn(tr("Back to Keys"), { href: "/keys", cls: "btn-quiet" }))]);
  if (S.session && S.session.admin === false) return page(lead(S, "Authorize your key for the chain.", "This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to sign."));
  if (appTalks(S)) return page(appWindow(S, A));
  discover(() => A.rerender());
  if (!G.wallet || G.phase === "connecting") return page(choose(S, A, foundWallets()));
  const info = G.info;
  // No Sign without the node's whole answer: the draft is checked against
  // the keys the chain names, and without them a dropped key would pass.
  if (!readable(info)) return page(cantRead(S, A));
  if (walletTdh(info) != null && Number(walletTdh(info)) <= 0) return page(noTdh(S, A));
  return page(ready(S, A));
}

function cantRead(S, A) {
  const G = flow(S);
  return layout(".authgrid", [eyebrow(), h("h1.h1", tr("Authorize your key for the chain.")), h("p.lede.authlede", LEDE)],
    [h("div.card.bad-card", h("p.statehead.bad", icon("alert", "g"), h("span", tr("This validator couldn't read this wallet's keys on the chain."))),
      h("p.small.m0", tr("Signing waits until it can, so this authorization can't drop a key your other computers use."))),
    G.msg ? h("p.fielderr", icon("alert", "g"), G.msg) : null,
    h("div.btns.mt20", btn(G.phase === "reading" ? tr("Reading…") : tr("Try again"), { on: () => reread(S, A), disabled: G.phase === "reading" }))],
    walletCard(S));
}

async function reread(S, A) {
  const G = flow(S);
  const req = ++G.req;
  Object.assign(G, { phase: "reading", msg: null });
  A.rerender();
  const info = await getJson(`/api/v1/chain/authorization?wallet=${G.account}`).catch(() => null);
  if (G.req !== req) return;
  Object.assign(G, { phase: "idle", info, msg: readable(info) ? null : tr("It still couldn't. Try again in a minute.") });
  A.rerender();
}

const eyebrow = () => h("div.eyebrow1.mb12", h("span.label", tr("The 6529 chain")));
// Before the chain starts: what signing now gives, from the node's first
// day and genesis cut (ChainView.start_day, AuthorizationView.cut_time).
// With no genesis set, no day at all.
function startLine(S, info, n) {
  const c = S.chain || {};
  if (c.state !== "before_start") return null;
  const cut = info ? info.cut_time : null;
  const first = c.start_day != null ? dayDate(c.start_day) : null;
  const text = cut != null && Date.now() < cut
    ? `Sign before ${at(cut)} and ${n > 1 ? "your keys validate" : "your key validates"} from the chain's first day${first ? `, ${first}` : ""}.`
    : first == null ? "The chain's first day isn't set yet. Sign now and this computer sends it when the chain starts."
      : `The chain starts ${first}. Sign now and ${n > 1 ? "your keys join" : "your key joins"} ${info && info.joins_day != null ? `on ${dayDate(info.joins_day)}` : "the day after it starts"}.`;
  return h("p.authwhen", icon("clock", "g"), h("span", text));
}
const LEDE = "One more signature lets your key vote on the 6529 chain and earn awards. No gas, and it moves nothing.";
function lead(S, title, lede, ...more) {
  return h("div", { "data-answer": "" }, eyebrow(), h("h1.h1", title), h("p.lede.authlede", lede), more);
}
// The sentence the wallet shows, word for word (chain.js AUTH_PURPOSE).
const promise = () => h("div.promise.short", h("span.label", tr("Your wallet shows this sentence")), h("q", AUTH_PURPOSE),
  howBox(tr("Your daily one lets your keys sign daily TDH for your whole identity. This one lets them vote on the 6529 chain for your identity's TDH, and earn its awards. “This account” is your identity, or this wallet alone if it's in no identity."), null, null, tr("Why a second signature")));

function appWindow(S, A) {
  const url = sessionLink(S, A, "/keys/chain");
  return layout(".authgrid", [eyebrow(), h("h1.h1", tr("Authorize your key for the chain.")), h("p.lede.authlede", LEDE)], [promise(),
    h("div.btns.mt20", h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer", "aria-disabled": url ? null : "true", onclick: (e) => { if (!url) { e.preventDefault(); A.flash(tr("The link is on its way. Press again in a moment.")); } } }, icon("globe", ""), h("span", tr("Sign in your browser")))),
    h("p.cap.mt12", tr("This step opens in your default browser, where your wallet is."))],
  [h("div.card", h("span.label", tr("Other ways to sign")), h("ul.list.tight",
    h("li", icon("globe", "g"), h("span", h("b", tr("Another browser on this computer. ")), tr("Copy a one-time link, then paste it into the address bar of the browser with your wallet."), h("br"), linkButton(S, A, false, "/keys/chain"))),
    h("li", icon("key", "g"), h("span", h("b", tr("A hardware wallet. ")), "Connect it through MetaMask or Rabby in your browser."))))]);
}

function choose(S, A, wallets) {
  const G = flow(S);
  return layout(".authgrid", [eyebrow(), h("h1.h1", tr("Authorize your key for the chain.")), h("p.lede.authlede", LEDE)], [promise(),
    wallets.length ? h("div.card.mt16", h("span.label", tr("Wallets in this browser")), h("div.wallets", wallets.map((w) => h("button.wallet", { type: "button", onclick: () => connect(S, A, w) },
      w.info.icon && /^data:image\/(png|svg\+xml|webp|jpeg|gif);/i.test(w.info.icon) ? h("img", { src: w.info.icon, alt: "" }) : h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()),
      h("span", w.info.name || tr("Browser wallet"), h("small", G.phase === "connecting" && G.wallet === w ? tr("Connecting…") : "found"))))))
      : h("div.card.dashed.mt16", h("p.statehead", icon("info", "g"), tr("No wallet in this browser.")), h("p.small.m0", tr("Use the browser where your wallet is."))),
    G.msg ? h("p.fielderr", icon("alert", "g"), G.msg) : null], null);
}

async function connect(S, A, w) {
  const G = flow(S);
  const req = ++G.req;
  Object.assign(G, { wallet: w, phase: "connecting", msg: null, info: null });
  A.rerender();
  try {
    const accounts = await w.provider.request({ method: "eth_requestAccounts" });
    if (G.req !== req) return;
    const acct = accounts && accounts[0] ? String(accounts[0]) : "";
    if (!isAddress(acct)) throw Object.assign(new Error("no wallet"), { code: -1 });
    G.account = acct;
    // the wallet's own TDH, its other wallets and the keys the chain names for it
    G.info = await getJson(`/api/v1/chain/authorization?wallet=${acct}`).catch(() => null);
    if (G.req !== req) return;
    G.phase = "idle";
  } catch (e) {
    if (G.req !== req) return;
    Object.assign(G, { wallet: null, phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${w.info.name || "your wallet"}. Nothing was connected.` : tr`${w.info.name || "Your wallet"} didn't answer. Try again.` });
  }
  A.rerender();
}

function walletCard(S, none = false) {
  const G = flow(S), info = G.info || {};
  return h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", (G.wallet.info.name || "?").slice(0, 1)), G.wallet.info.name || tr("Your wallet")), h("div.waddr", short(G.account)),
    none
      ? h("div.wline.bad.wide-line", icon("alert", "g"), h("span", h("b", tr("No TDH counts for this wallet.")), tr(" Connect a wallet of an identity with TDH.")))
      // before the chain seats it, the node gives no figure (counted is null
      // for a wallet with no authorization, C2): the chain stores the
      // account's TDH on its own weight day
      : walletTdh(info) == null ? h("div.wline", icon("info", "g dim"), h("span", tr("The chain counts your identity's whole TDH when it takes the authorization. Your identity's awards are paid to this wallet.")))
      : h("div.wline", icon("checkc", "g"), h("span", h("b", tr`This wallet counts for ${tdh(walletTdh(info))} TDH`), ", your identity's whole TDH. Your identity's awards are paid to this wallet.")));
}

function othersCard(S) {
  const others = otherWallets(flow(S).info);
  if (!others.length) return null;
  // one seat per identity counts: signing another wallet adds no TDH, and
  // the newest one takes the seat at the next fix (spec 3177de4)
  return h("div.card.othercard", h("span.label", others.length === 1 ? tr("Your other wallet") : tr("Your other wallets")),
    h("p.small.dim.m0", tr`Your identity's other ${others.length === 1 ? "wallet doesn't" : "wallets don't"} need to sign. The chain counts all its TDH through one wallet.`));
}

// The keys the message names: those the chain names for this wallet
// already (other computers' included), and this computer's.
function keysNamed(S) {
  const info = flow(S).info || {};
  // the chain's own pubkey when it gives one, else this computer's key with
  // that code, so the striped chip draws; other computers'
  // keys without a pubkey keep the code alone
  const ours = (code) => mine(S).find((p) => keyCode(p) === code) || null;
  const list = namedKeys(info).map((k) => ({ code: k.code, name: k.name || "another computer", pubkey: k.pubkey || ours(k.code) }));
  const O = machine(S);
  for (const p of mine(S)) if (!list.some((k) => k.code === keyCode(p))) list.push({ code: keyCode(p), name: O.device, pubkey: p });
  return list;
}

function ready(S, A) {
  const G = flow(S);
  const name = G.wallet.info.name || "your wallet";
  // while the wallet is open, the keys of the checked draft, never the guess
  const keys = G.draftKeys || keysNamed(S);
  const O = machine(S);
  const check = h("div.card.you.checkcard", h("h3", tr`Two things to check in ${name}`), h("ol",
    h("li", h("span", keys.length === 1 ? [tr("The "), h("b", "pubkey"), tr(" ends in these characters.")] : [tr("Each "), h("b", "pubkey"), tr(" ends in one of these.")],
      keys.map((k) => h("span.keyline", k.pubkey ? keycode(k.pubkey) : h("span.keycode", h("span", k.code)), h("span.dim", k.name === O.device ? `${k.name}, this computer` : k.name))))),
    h("li", h("span", tr`At the top, ${name} shows who asked. It starts with `, h("b", host()), `, ${local() ? tr("this computer") : "this validator's own page"}. If it doesn't, press Reject.`))));
  const waiting = G.phase === "drafting" || G.phase === "signing" || G.phase === "sending";
  const action = waiting
    ? h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", G.phase === "signing" ? tr`Waiting for ${name}…` : tr("Getting it ready…")),
      h("p.small.dim.m0", [keys.length === 1 ? tr("Check the pubkey ends in ") : tr("Check each pubkey ends in one of "), h("b.mono", keys.map((k) => k.code).join(", ")), ", then press Sign there. Nothing is sent until you do."])),
      G.phase === "signing" ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { G.req++; G.phase = "idle"; A.rerender(); } }) : null)
    : h("div.signrow", h("div.btns", btn(tr`Sign in ${name}`, { on: () => sign(S, A) }), btn(tr("Use another wallet"), { cls: "btn-quiet", on: () => { Object.assign(G, { wallet: null, account: null, info: null }); A.rerender(); } })),
      h("p.cap", tr`No fee, so a wallet with no ${cur(S)} can join.`));
  // Your other wallets: beside the wallet on a wide window, after Sign on a
  // phone, so Sign stays near the top there.
  const others = othersCard(S);
  return layout(".authgrid", [eyebrow(), h("h1.h1", tr`Authorize ${keysWord(keys.length)} for the chain.`), h("p.lede.authlede", LEDE), startLine(S, G.info, keys.length)],
    [promise(), check, G.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), G.msg)) : null, action, others ? h("div.phone-only", others) : null],
    [walletCard(S), others ? h("div.wide-only", othersCard(S)) : null]);
}

function noTdh(S, A) {
  const G = flow(S), name = G.wallet.info.name || "your wallet";
  return layout(".authgrid", [eyebrow(), h("h1.h1", tr("Use a wallet of an identity with TDH.")), h("p.lede.authlede", tr("The chain counts the TDH of a wallet's whole identity, or of the wallet alone if it's in none."))],
    [h("div.card.bad-card", h("p.statehead.bad", icon("alert", "g"), h("span", tr("No TDH counts for wallet "), h("span.mono", short(G.account)), ", so it can't authorize.")), h("p.small.m0", tr`In ${name}, switch to a wallet of an identity with TDH, then connect again.`)),
      h("div.btns.mt20", btn(tr("Connect again"), { on: () => connect(S, A, G.wallet) }))],
    [walletCard(S, true), othersCard(S)]);
}

// The node's refusal words are the one source (chain-api words.rs, C2's
// L10): the page shows the 409 body's `words` as they come, and keeps no
// table of its own. A body without words (a node before words.rs) gets
// this.
const REFUSED_ANY = "The chain refused this authorization. Nothing changed. This validator's log has the reason.";

async function sign(S, A) {
  const G = flow(S), c = S.chain || {};
  const req = ++G.req;
  const name = G.wallet.info.name || "your wallet";
  if (!readable(G.info)) return;
  Object.assign(G, { phase: "drafting", msg: null });
  A.rerender();
  try {
    const d = await postJson("/api/v1/chain/authorization/draft", { wallet: G.account });
    if (G.req !== req) return;
    if (!d || typeof d !== "object" || typeof d.draft_id !== "string" || !d.typed_data || typeof d.typed_data !== "object" || !d.typed_data.message || !Array.isArray(d.typed_data.message.keys)) {
      Object.assign(G, { phase: "idle", msg: tr`This validator sent back an authorization this page can't read, so it never reached ${name}. Nothing was signed.` });
      return A.rerender();
    }
    const problems = checkAuthDraft(d.typed_data, { salt: c.registry_domain, networkId: c.network_id, wallet: G.account, mine: mine(S), named: namedKeys(G.info), lastVersion: (G.info && G.info.auth_version) || 0, now: Date.now(), mainnet: !!(S.session && S.session.network === "mainnet") });
    if (problems.length) { Object.assign(G, { phase: "idle", msg: tr`This validator prepared a different authorization from the one this page shows, so it never reached ${name}: ${problems[0]}. Nothing was signed.` }); return A.rerender(); }
    // the card now shows the keys the wallet will sign, from the checked draft
    // each key's name from the draft's own list, matched by the full key
    // when the node gives it (API-SAMPLES section 9), else by its code
    const byKey = new Map((d.keys || []).filter((k) => k.pubkey).map((k) => [String(k.pubkey).toLowerCase(), k.name]));
    const byCode = new Map((d.keys || []).filter((k) => !k.pubkey).map((k) => [String(k.code).toLowerCase(), k.name]));
    G.draftKeys = d.typed_data.message.keys.map((k) => {
      const full = String(k.pubkey).toLowerCase(), code = full.slice(-8);
      const named = byKey.get(full) || byCode.get(code);
      return { code, pubkey: k.pubkey, name: named || (mine(S).some((p) => p.toLowerCase() === full) ? machine(S).device : "another computer") };
    });
    G.phase = "signing";
    A.rerender();
    const signature = await G.wallet.provider.request({ method: "eth_signTypedData_v4", params: [G.account, JSON.stringify(d.typed_data)] });
    if (G.req !== req) return;
    G.phase = "sending";
    A.rerender();
    const r = await postJson("/api/v1/chain/authorization", { draft_id: d.draft_id, signature });
    // the node's view from now on, which says when the key joins
    const fresh = await getJson(`/api/v1/chain/authorization?wallet=${G.account}`).catch(() => null);
    const base = fresh && fresh.state && fresh.state !== "none" ? fresh : { ...(G.info || {}), ...r };
    Object.assign(G, { phase: "idle", done: { ...base, wallet: base.wallet || G.account, id: base.id || r.id, keys: fresh && readable(fresh) && fresh.keys.length ? fresh.keys : G.draftKeys || keysNamed(S), auth_version: d.auth_version, signed_at: Date.now() }, draftKeys: null });
    A.rerender();
  } catch (e) {
    if (G.req !== req) return;
    const words = e && e.data && (e.data.words || e.data.code) ? e.data.words || REFUSED_ANY : null;
    // 503: the engine didn't answer within its 2 s. Before the wallet, nothing
    // was signed; after it, a second signature the same day is refused
    // (0x2C15) and changes nothing, so trying again is safe.
    const late = e && e.status === 503 ? (G.phase === "sending" ? "This validator didn't answer in time, and this page can't tell whether your signature went out. Signing again is safe." : "This validator didn't answer in time. Nothing was signed. Try again in a minute.") : null;
    Object.assign(G, { phase: "idle", draftKeys: null, msg: e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was signed.` : words || late || tr`Something stopped it before it was sent: ${(e && e.message) || "no answer"}. Nothing was sent.` });
    A.rerender();
  }
}

// Why the chain's genesis left this wallet out of the first roster
// (AuthorizationView.left_out, from the genesis files), when it isn't
// registered again since: a key the daily side now counts means the next
// update seats it, as for any wallet registered after the start.
export function leftOut(S) {
  const V = S.chainAuth;
  const why = V && V.left_out && LEFT_OUT[V.left_out.reason] ? V.left_out : null;
  if (!why) return null;
  const me = S.status && S.status.keys && S.status.keys[0];
  // registered again since: this computer's key counts on the daily side,
  // under a grant that took effect after the day the genesis counted
  const g = latestGrant(S);
  const since = !!(me && me.granted_for) && !!g && g.effective_from_day != null && g.effective_from_day > why.tdh_day;
  if (REREGISTER.includes(why.reason) && since) return null;
  return why;
}
// Reasons a new daily authorization clears, pooled_key's with keys of its
// own: once this computer's key counts on the daily network under it, the
// next update seats it.
const REREGISTER = ["no_grant", "no_key", "pooled_key", "tie", "void", "invalid"];
// No TDH that day: once the wallet holds TDH now (the node's current
// figure), the next update seats it.
// The account holds TDH now: any positive figure the node gives for it
// (identity weight: a seated wallet carries all its account's TDH, the
// choice made for rule version 1).
const holdsNow = (S) => { const t = S && S.chainAuth && S.chainAuth.tdh; return !!t && (Number(t.counted || 0) > 0 || Number(t.wallet_tdh || 0) > 0); };
const dayOf = (w) => (w.tdh_day != null ? dayDate(w.tdh_day) : "the day the chain counted");
const leftNoTdh = (w, S) => `Your identity held no TDH on ${dayOf(w)}. ${holdsNow(S) ? `It holds TDH now, so it joins ${joinsWhen(S)}.` : `Once it holds TDH, it joins ${joinsWhen(S)}.`}`;
const leftNoTdhLine = (w, S) => (holdsNow(S) ? tr`Not on the chain yet. It joins ${joinsWhen(S)}.` : tr`Not on the chain. Your identity held no TDH on ${dayOf(w)}.`);
// Not on the daily network's final roster for the first roster's cycle
// (tdh_day + 1): none of its keys signed daily TDH there in the 7 days
// before. Under rule version 2's join rules a node sends its daily grant
// once it's on the daily roster again, with nothing to sign (the spec,
// 11 Nov; selfJoin).
// Signing now, by the node's own view: this computer's key has a slice of
// weight on today's daily roster (KeyView.weight), which holds only keys
// that are live (a vote in the 7-cycle window), with positive weight and not
// excluded (P53 6.2; 11 Nov). The signer's own record
// of its last signature isn't enough: one that never reached another
// validator leaves the account off the roster.
export const signsNow = (S) => {
  const me = S && S.status && S.status.keys && S.status.keys[0];
  return !!me && me.weight != null && Number(me.weight) > 0;
};
const weekTo = (w) => (w.tdh_day != null ? `in the week to ${dayDate(w.tdh_day + 1)}` : "when the chain counted");
const notSigning = (w, S) => tr`It signed no daily TDH ${weekTo(w)}. ${signsNow(S) ? `It does now, so it joins ${joinsWhen(S)}.` : `Once it signs, it joins ${joinsWhen(S)}.`}`;
const notSigningLine = (w, S) => (signsNow(S) ? tr`Not on the chain yet. It joins ${joinsWhen(S)}.` : tr`Not on the chain. Your validator signed no daily TDH ${weekTo(w)}.`);
const CHECK_NETWORK = "Check that it's online and connected to other validators, on Network.";
// tie, void, invalid, said plainly
const notHonoured = (w, S) => tr`Your wallet's daily authorization doesn't count either. Authorize it again on Keys, and it joins ${joinsWhen(S)}.`;
// The words for each reason, true under rule versions 1 and 2 (the spec,
// 11 Nov): nothing in rc.16 seats a left-out wallet, and under rule
// version 2's join rules the node seats it by itself once the reason is
// gone (selfJoin). Weight
// is the identity's (11 Nov): a seated wallet carries all its
// account's TDH, so no TDH is lost when another wallet is seated (stale),
// and only an account with no TDH at all is left out for weight.
const OUT_H1 = "Your validator isn't on the chain.";
const LEFT_OUT = {
  zero_weight: { h1: OUT_H1, lede: leftNoTdh, line: leftNoTdhLine },
  no_leaf: { h1: OUT_H1, lede: leftNoTdh, line: leftNoTdhLine },
  no_grant: { keys: true, h1: OUT_H1, lede: (w, S) => tr`Your wallet had no daily authorization when the chain started. Authorize it on Keys, and it joins ${joinsWhen(S)}.`, line: () => tr("Not on the chain. Authorize this validator for daily TDH.") },
  no_key: { keys: true, h1: OUT_H1, lede: (w, S) => tr`Your wallet's daily authorization names no keys. Authorize this computer's key on Keys, and it joins ${joinsWhen(S)}.`, line: () => tr("Not on the chain. Your daily authorization names no keys.") },
  pooled_key: { keys: true, h1: OUT_H1, lede: (w, S) => tr`Another wallet's authorization names this computer's key too. Replace the key on Keys, and it joins ${joinsWhen(S)}.`, line: () => tr("Not on the chain. Another wallet names this computer's key too.") },
  tie: { keys: true, h1: OUT_H1, lede: notHonoured, line: () => tr("Not on the chain. Authorize this validator again for daily TDH.") },
  void: { keys: true, h1: OUT_H1, lede: notHonoured, line: () => tr("Not on the chain. Authorize this validator again for daily TDH.") },
  invalid: { keys: true, h1: OUT_H1, lede: notHonoured, line: () => tr("Not on the chain. Authorize this validator again for daily TDH.") },
  not_on_daily_roster: { net: (w, S) => !signsNow(S), h1: OUT_H1, lede: notSigning, line: notSigningLine },
  stale: { quiet: true, h1: "Your identity joined through another wallet.", lede: () => tr("All your identity's TDH counts through that wallet, this one's included, and the awards are paid to it."), line: () => tr("Your identity joined through another wallet.") },
};

export const leftOutWords = (why) => LEFT_OUT[why.reason];
// The action line beside Open Network, as "Your validator isn't voting." has it.
export const checkNetwork = () => h("p.nothing.warn", icon("alert", "g"), h("span", CHECK_NETWORK));

// rc.16, with no chain authorization yet: the next release joins it, with
// nothing to sign; a validator not registered for the daily network
// registers there first.
function joinLater(S) {
  const cur = (S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
  const why = leftOut(S);
  if (why) {
    const w = LEFT_OUT[why.reason];
    // a tag marks the state before the lede is read
    const head = h("div.eyebrow1.mb12", h("span.label", tr("The 6529 chain")), why.reason === "stale" ? null : h("span.tag", tr("Not validating")));
    const net = !!(w.net && w.net(why, S));
    return [h("div", { "data-answer": "" }, head, h("h1.h1.mb12.joinh1", w.h1), h("p.lede", w.lede(why, S)), w.keys ? null : net ? checkNetwork() : nothingToDo(w.done)),
      h("div.btns.mt24", w.keys ? btn(tr("Open Keys"), { href: "/keys", cls: "btn-primary", icon: "key" }) : net ? btn(tr("Open Network"), { href: "/network", cls: "btn-primary" }) : btn(tr("Back to Keys"), { href: "/keys", cls: "btn-quiet" }))];
  }
  // the chain names this computer's key already (GET /chain/me), before
  // this wallet's view says so: on the chain, never "joins"
  const seat = chainSeat(S);
  if (seat && seat.mine) {
    return [h("div", { "data-answer": "" }, eyebrow(), h("h1.h1.mb12.joinh1", ON_CHAIN),
      h("p.lede", tr("The chain names this computer's key for your wallet.")), nothingToDo()),
    h("div.btns.mt24", btn(tr("Back to Keys"), { href: "/keys", cls: "btn-quiet" }))];
  }
  if (!dailyRegistered(S)) {
    return [h("div", { "data-answer": "" }, eyebrow(), h("h1.h1.mb12", tr("Your validator isn't authorized yet.")),
      h("p.lede", tr`Authorize it for daily TDH on Keys. It joins the chain ${joinsWhen(S)} after that.`)),
    h("div.btns.mt24", btn(tr("Open Keys"), { href: "/keys", cls: "btn-primary", icon: "key" }))];
  }
  // under the join rules: it sends its daily authorization itself, with
  // nothing to sign
  const self = selfJoin(S);
  const lede = self ? tr`It uses its daily authorization, so there is nothing to sign. Until it joins, it signs daily TDH as before and earns no ${cur}.` : tr`Until then it signs daily TDH as before and earns no ${cur}.`;
  return [h("div", { "data-answer": "" }, eyebrow(), h("h1.h1.mb12.joinh1", self ? tr`Your validator joins the chain ${joinsWhen(S)}.` : tr("Your validator joins with the next update.")),
    h("p.lede", lede), self ? nothingToDo() : waitLine(S)),
  h("div.btns.mt24", btn(tr("Back to Keys"), { href: "/keys", cls: "btn-quiet" }))];
}

// The node's newer view of the wallet just signed, once the poll has it.
function latest(S, D) {
  const V = S.chainAuth;
  if (!V || !D.wallet || String(V.wallet).toLowerCase() !== String(D.wallet).toLowerCase() || !V.state || V.state === "none") return D;
  if ((V.auth_version || 0) < (D.auth_version || 0)) return D;
  return { ...D, ...V, signed_at: D.signed_at };
}

// Where a wallet's chain authorization is, from the node's own view (GET
// /api/v1/chain/authorization), so it reads the same after a reload: its
// state, the days the node gives and the way on. The node works out every
// day; the page names them.
function status(S, A, V) {
  const c = S.chain || {};
  const G = flow(S);
  const before = c.state === "before_start", start = c.start_day;
  const ours = (code) => mine(S).find((p) => keyCode(p) === code) || null;
  const list = Array.isArray(V.keys) && V.keys.length ? V.keys.filter((k) => !k.status || k.status === "named").map((k) => ({ code: k.code, pubkey: k.pubkey || ours(k.code), name: k.name || "another computer" })) : keysNamed(S);
  const many = list.length > 1;
  const Key = many ? "Your keys" : "Your key", it = many ? "They" : "It", s1 = many ? "" : "s";
  const joins = V.joins_day, first = V.first_spendable_day;
  const firstLine = first != null ? ` Your first ${cur(S)} is available ${dayDate(first)} after 00:04 UTC.` : "";
  const signedAt = timeMs(V.signed_at);
  const signed = step("done", tr("Signed"), signedAt ? at(signedAt) : "");
  const block = V.height != null ? `Block ${V.height.toLocaleString("en-US")}` : "";
  const again = () => { Object.assign(G, { again: true, done: null, wallet: null, account: null, info: null, msg: null }); A.rerender(); };
  let tag = tr("Authorized"), tagCls = "final", h1, lede, steps = null, how = null, act = null, check = null;
  // the account's roster run, when this view is its wallet's
  const R = S.awards && S.awards.roster && S.awards.account && String(S.awards.account).toLowerCase() === String(V.wallet).toLowerCase() ? S.awards.roster : null;
  // Seated by the genesis and the chain not started yet: on the first
  // roster, never "voting since" a day still to come (rc.16 seats every
  // validator by its daily grant, in_roster from the chain's first day).
  switch (V.state === "in_roster" && before ? "collected" : V.state) {
    case "left":
      // the holder's own leave: it stays off until the wallet signs again
      tag = tr("Left the chain"); tagCls = "";
      h1 = tr("Your validator left the chain.");
      lede = tr`Your wallet took your validator off the chain${V.left_day != null ? ` on ${dayDate(V.left_day)}` : ""}. ${SIGNING ? tr("Authorize it again to come back.") : tr("Your wallet can't authorize it again from this version.")}`;
      if (SIGNING) act = btn(tr("Authorize again"), { cls: "btn-primary", icon: "key", on: again });
      break;
    case "collected":
      tag = tr("From the first day");
      h1 = tr`${Key} validate${s1} from the chain's first day.`;
      {
        // the first day may not be set yet: the roster is, before entry 0
        const d1 = joins != null ? joins : start;
        lede = d1 != null ? tr`${it} earn${s1} from ${firstFrom(c, d1)}.${firstLine}` : tr`${it} earn${s1} from the chain's first day, which isn't set yet.`;
        steps = [signed, step("done", tr("Set for the first day"), ""), step("now", tr("Voting and earning"), d1 != null ? tr`From ${dayDate(d1)}` : tr("From the first day"))];
      }
      break;
    case "sent":
      if (before && V.cut_time != null && Date.now() < V.cut_time) {
        // signed before the cut: kept, and added to the first roster at it
        // (H13: "sent", then "collected" once the cut puts it there)
        tag = tr("Signed"); tagCls = "";
        h1 = tr("Signed for the chain's first day.");
        lede = `${it} join${s1} the chain's validators on ${onAt(V.cut_time)} and earn${s1} from the first day${start != null ? `, ${dayDate(start)}` : ""}.`;
        steps = [signed, step("now", tr("Set for the first day"), at(V.cut_time)), step("", tr("Voting and earning"), start != null ? tr`From ${dayDate(start)}` : tr("From the first day"))];
      } else if (before && start == null) {
        tag = tr("Signed"); tagCls = "";
        h1 = tr("Signed for the chain.");
        lede = tr("The 6529 chain hasn't started, and no day is set for it.");
        steps = [signed, step("now", tr("Sent when the chain starts"), tr("No day set yet")), step("", tr("Voting and earning"), "")];
      } else if (before) {
        tag = tr("Signed"); tagCls = "";
        h1 = joins != null ? tr`${Key} join${s1} the chain ${dayDate(joins)}.` : tr("Signed for the chain.");
        lede = `${joins != null ? tr`${it} earn${s1} from that day.` : ""}${firstLine}`.trim();
        steps = [signed, step("now", tr("Sent when the chain starts"), `${dayDate(start)}, from 00:00 UTC`), step("", tr("Voting and earning"), joins != null ? tr`From ${dayDate(joins)}` : "")];
        how = howBox(V.cut_time != null ? tr`The chain's first validators were set at ${at(V.cut_time)}. A signature after that joins the day after the chain starts.`
          : tr("The chain starts with 6529's own validators. Everyone who signs before it starts joins the next day."), null, null, tr("Why not the first day"));
      } else {
        tag = tr("Sent"); tagCls = "";
        h1 = tr("Your signature is waiting for a block.");
        lede = tr("A block usually takes it within a minute. This computer sends it again every hour until one does.");
        steps = [signed, step("now", tr("In a block"), tr("Waiting")), step("", tr("Voting and earning"), tr("Once it's in a block"))];
      }
      break;
    case "in_block":
      // The chain applied the authorization. A join date can be historical.
      h1 = tr("Authorized for the chain.");
      lede = "This account isn't on today's validator list. " + (joins != null ? `The recorded join date is ${dayDate(joins)}.` : "No start date is shown.");
      steps = [signed, step("done", tr("In a block"), block), step("now", tr("Voting and earning"), tr("Not on today's list"))];
      break;
    case "in_roster":
      if (unseated(V) && unseated(V).all) {
        const u = unseated(V), w = unseatedWho(S, u), W = seatWords(u, w);
        const today = todaysList(S, V);
        tag = W.tag;
        tagCls = "";
        h1 = W.line;
        lede = [u.seat === "left_out" ? tr`A later list may add ${w.many ? "them" : "it"}.` : tr("The chain fixes each day's validators the day before."), today].filter(Boolean).join(" ");
        steps = [signed, step("done", tr("In a block"), block), step(W.cls, tr("Voting and earning"), W.step)];
        break;
      }
      tag = tr("Validating");
      // The German catalog supplies the stem "stimm" before the ending.
      h1 = language().locale === "de-DE"
        ? tr`${tr(Key)} vote${many ? "en" : "t"} on the chain.`
        : tr`${Key} vote${s1} on the chain.`;
      lede = joins != null ? tr`${many ? tr("They have") : tr("It has")} been validating since ${dayDate(joins)}, earning ${cur(S)} each day.` : tr`${many ? tr("They are") : tr("It is")} validating, earning ${cur(S)} each day.`;
      // a key added beside seated ones: when it joins
      if (unseated(V)) lede += ` ${seatWords(unseated(V), unseatedWho(S, unseated(V))).line}`;
      steps = [signed, joins != null && joins === start ? step("done", tr("Set for the first day"), "") : step("done", tr("In a block"), block), step("ok-final", tr("Voting and earning"), joins != null ? tr`Since ${dayDate(joins)}` : "")];
      act = btn(BALANCE_TAB, { href: "/account", cls: "btn-ghost", icon: "coins" });
      break;
    case "left_roster":
      tag = tr("Not validating"); tagCls = "";
      h1 = tr`${Key} ${many ? "aren't" : "isn't"} validating.`;
      {
        // its last counted vote, from the node's roster run for its account
        const R0 = S.awards && S.awards.roster && S.awards.account && String(S.awards.account).toLowerCase() === String(V.wallet).toLowerCase() ? S.awards.roster : null;
        // the same run off the roster as this view's, or none
        const R = R0 && !R0.on && R0.left_day === V.left_day && R0.last_vote_day != null && R0.last_vote_day < V.left_day ? R0 : null;
        const voted = R && R.last_vote_day != null ? `, after ${many ? "their" : "its"} last vote on ${dayDate(R.last_vote_day)}` : "";
        const left = V.left_day != null ? tr`${it} left on ${dayDate(V.left_day)}${voted}. ` : "";
        // rc.16: the next update brings a lapsed validator back; under rule
        // version 2's join rules the node's own key does, once it's back
        // online (selfJoin)
        // (selfJoin); the roster's facts under the join rules either way
        const self = SIGNING || selfJoin(S);
        const rules = SIGNING || joinRules(S);
        lede = !self ? `${left}${it} rejoin${s1} the chain with the next update. Until then ${many ? "they earn" : "it earns"} no ${cur(S)}.` : `${left}${rejoinsLine(S, many)}`;
        if (rules && inLine(R0)) lede = `${left}${IN_LINE}`;
        if (rules && cantRejoin(R0)) {
          // no vote counted since it last joined: its own key can't bring
          // it back; a new daily authorization does
          tag = tr("Not voting");
          h1 = tr("Your validator isn't voting.");
          lede = tr`None of its votes reached the chain since it joined, so it can't rejoin by itself.${tdhApplied(S) ? ` ${notVotingNext(S)}` : ""}`;
          check = checkNetwork();
          act = btn(tr("Open Network"), { href: "/network", cls: "btn-primary" });
        }
        if (rules && rejoinNoVote(R)) {
          // it rejoined and lapsed again with no vote: it can sign but its
          // votes don't reach the chain (the spec's risk 2)
          tag = tr("Not voting");
          h1 = tr("Your validator isn't voting.");
          lede = tr`It rejoined on ${dayDate(R.rejoined_day)}, but none of its votes reached the chain, so it stopped validating again.`;
          check = checkNetwork();
          act = btn(tr("Open Network"), { href: "/network", cls: "btn-primary" });
        }
      }
      break;
    case "superseded":
      tag = tr("Not applied"); tagCls = "";
      h1 = tr("A newer authorization took its place.");
      // the newer one may name this computer's key already: then there is
      // nothing to sign
      if (namesMine(S, V)) lede = tr("This wallet signed a newer authorization, and the chain took that one. It names this computer's key.");
      else if (!SIGNING) lede = selfJoin(S) ? tr`This wallet signed a newer authorization, and the chain took that one. It doesn't name this computer's key. Authorize the key again on Keys, and it joins ${joinsWhen(S)}.` : tr("This wallet signed a newer authorization, and the chain took that one. It doesn't name this computer's key, which joins with the next update.");
      else {
        lede = tr("This wallet signed a newer authorization, and the chain took that one. It doesn't name this computer's key. Authorize again to add it.");
        act = btn(tr("Authorize again"), { cls: "btn-primary", icon: "key", on: again });
      }
      break;
    default:
      h1 = tr("Authorized for the chain.");
      lede = "";
  }
  // the chain names another computer's key for the account, and this
  // computer's key holds its daily grant: this computer isn't validating,
  // and takes the seat over by itself (chainSeat)
  if (seatElsewhere(S, V)) {
    tag = tr("Not validating"); tagCls = "";
    h1 = SEAT_H1;
    lede = takesOver(S);
    steps = null; how = null; act = null;
    check = selfJoin(S) || switchWords(S) ? null : waitLine(S);
  }
  // each key as the ready screen and Keys show one: its striped code, then its computer
  const O = machine(S);
  const kv = h("div", { class: `card txcard authkv${steps ? "" : " mt24"}` }, h("dl.kv", h("dt", tr("Wallet")), h("dd", h("span.mono", short(V.wallet || G.account))), h("dt", tr("Your identity's TDH")), h("dd", walletTdh(V) != null ? tdh(walletTdh(V)) : tr("Not known yet")),
    h("dt", many ? tr("Keys") : tr("Key")), h("dd", list.map((k) => h("span.keyline", k.pubkey ? keycode(k.pubkey) : h("span.keycode", h("span", k.code)), h("span.dim", k.name === O.device ? `${k.name}, this computer` : k.name)))),
    h("dt", tr("Daily TDH")), h("dd", tr("Signs as before"))));
  // no button for the account's other wallets: signing one adds no TDH
  const other = null;
  const forFirst = before && V.state === "sent" && V.cut_time != null && Date.now() < V.cut_time;
  // the daily side from its own state: leaving by Keys › Stop ends both
  const daily = dailyRegistered(S) ? "Daily TDH signing goes on as before." : "Daily TDH signing stopped too.";
  const quiet = forFirst ? "This computer keeps your signature until then." : before && V.state === "sent" ? "This computer keeps your signature and sends it when the chain starts." : V.state === "left" ? daily : "Daily TDH signing goes on as before.";
  return [h("div", { "data-answer": "" }, h("div.eyebrow1.mb12", h("span.label", tr("The 6529 chain")), h("span", { class: `tag${tagCls ? " " + tagCls : ""}` }, tag)),
    h("h1.h1.mb12", h1), lede ? h("p.lede", lede) : null,
    // something to sign: the lede says it, and the button leads the row below
    check || (act && V.state !== "in_roster" ? null : nothingToDo(quiet)), how),
  steps ? h("div.steps.txsteps.authsteps", steps) : null, kv,
  h("div.btns.mt24.authbtns", act, other, btn(tr("Back to Keys"), { href: "/keys", cls: "btn-quiet" }))];
}

// Where this computer stands on the 6529 chain, in one line, its mark and
// the way on: Keys' card and the Chain page say it alike. Null with no
// chain here, or while the wallet's authorization isn't read yet.
// A key change the chain hasn't seated yet (0.31.1; rc.28's `seated`,
// `named_from_day` and `named_seat`): the account is on today's roster,
// but today's roster, fixed the day before (a grant counts from the day's
// cutoff block), doesn't seat a key the latest authorization names. A
// tester who moved to a new computer read "Voting and earning" for a key
// with no weight today. Such a key votes from the start of the day the
// chain seats it. Null when every named key is seated, or the node
// doesn't say (a node before rc.28).
// A day is promised only where the chain keeps it (0.31.1):
// `seat` "fixed" once the node has read that day's fixed roster and it
// seats them ("joins"), "pending" before ("should join", a day the node
// works out), "left_out" when a fix after the authorization left a key out
// (no day), null when the node gives no day ("once the chain lists it").
export function unseated(V) {
  if (!V || V.state !== "in_roster" || !Array.isArray(V.keys)) return null;
  const named = V.keys.filter((k) => !k.status || k.status === "named");
  const out = named.filter((k) => k.seated === false);
  if (!out.length) return null;
  const said = ["fixed", "pending", "left_out"].includes(V.named_seat) ? V.named_seat : null;
  const day = said === "left_out" ? null : V.named_from_day ?? null;
  const seat = said === "left_out" ? "left_out" : day == null ? null : said || "pending";
  return { all: out.length === named.length, keys: out, day, seat };
}
// Whose the unseated keys are, for the sentence: this computer's ("Your
// key"), or, on a computer whose key the authorization no longer names,
// the identity's ("Your identity's new key"); "new" beside seated keys.
const heldHere = (S, k) => (k.pubkey && mine(S).some((p) => String(p).toLowerCase() === String(k.pubkey).toLowerCase())) || k.name != null;
export function unseatedWho(S, u) {
  const many = u.keys.length > 1;
  const noun = many ? "keys" : "key";
  return { many, who: u.keys.some((k) => heldHere(S, k)) ? (u.all ? `Your ${noun}` : `Your new ${noun}`) : `Your identity's new ${noun}` };
}
// This computer's own key, on today's list but no longer named.
export const mineSeatedOnly = (S, V) => !!V && (V.seated_keys || []).some((k) => heldHere(S, { pubkey: k.pubkey, name: null }));
// The sentence, the tag, and the Voting and earning step's words.
export function seatWords(u, w) {
  const D = u.day != null ? `${dayDate(u.day)}, 00:00 UTC` : null;
  const it = w.many ? "them" : "it";
  if (u.seat === "left_out") return { line: tr`${w.who} ${w.many ? "aren't" : "isn't"} on the chain's newest list of validators.`, tag: "Not on the list", step: "Not on the list", cls: "" };
  if (u.seat === "fixed") return { line: tr`${w.who} join${w.many ? "" : "s"} the chain's validators ${D}.`, tag: `Joins ${dayDate(u.day)}`, step: `From ${D}`, cls: "now" };
  if (u.seat === "pending") return { line: tr`${w.who} should join the chain's validators ${D}.`, tag: `Due ${dayDate(u.day)}`, step: `Due ${D}`, cls: "now" };
  return { line: tr`${w.who} join${w.many ? "" : "s"} the chain's validators once the chain lists ${it}.`, tag: "Not on the list yet", step: `Once the chain lists ${it}`, cls: "" };
}
// What today's list holds beside them: this computer's key, or the key the
// identity used before.
export const todaysList = (S, V) => (mineSeatedOnly(S, V) ? "This computer's key is on today's list only." : (V.seated_keys || []).length ? "Today's list still has the key your identity used before." : null);

export function chainStanding(S) {
  const c = S.chain;
  // no chain here, or the wallet's authorization not read yet: no line
  if (!c || authPending(S)) return null;
  const V = S.chainAuth;
  const st0 = V && V.state ? V.state : "none";
  const st = st0 === "in_roster" && c.state === "before_start" ? "collected" : st0;
  const R = S.awards && S.awards.roster;
  const before = c.state === "before_start";
  // a lapsed key comes back by itself: with the wallet's own signing, or
  // under the join rules once a TDH day applies (selfJoin); the roster's
  // facts under the join rules either way (joinRules)
  const self = SIGNING || !!selfJoin(S);
  const rules = SIGNING || !!joinRules(S);
  // the chain's own record of the account's seat (chainSeat): another
  // computer's key, which this computer takes over; or this computer's key,
  // named before this wallet's view says so
  const elsewhere = seatElsewhere(S, V);
  const U = unseated(V);
  const seat = chainSeat(S);
  const named = !SIGNING && st === "none" && !!seat && seat.mine;
  const words = elsewhere ? seatLine(S) : named ? ON_CHAIN : {
    none: leftOut(S) ? LEFT_OUT[leftOut(S).reason].line(leftOut(S), S)
      : notOpen(S) ? tr("Signing for the chain opens when a release announces it.")
      : !SIGNING ? (dailyRegistered(S) ? tr`Your validator joins the chain ${joinsWhen(S)}.` : tr("Not on the chain. Authorize this validator for daily TDH first."))
        : tr("Not authorized yet. One signature, no fee."),
    collected: V && V.joins_day != null ? `Validating from the chain's first day, ${firstFrom(c, V.joins_day)}.` : c.start_day != null ? `Validating from the chain's first day, ${firstFrom(c, c.start_day)}.` : "Validating from the chain's first day.",
    sent: before && V && V.cut_time != null && Date.now() < V.cut_time ? `Signed. It joins the chain's validators on ${onAt(V.cut_time)}.`
      : before ? (c.start_day != null ? `Signed. This computer sends it when the chain starts, ${dayDate(c.start_day)}.` : "Signed. This computer sends it when the chain starts.") : "Sent. Waiting for a block.",
    in_block: V && V.joins_day != null ? `In a block. The recorded join date is ${dayDate(V.joins_day)}.` : "In a block.",
    // plain words for "on the roster" (14 Nov 2026: "wtf does on
    // the roster mean"); the card's and the page's label names the chain
    in_roster: U && U.all ? [seatWords(U, unseatedWho(S, U)).line, todaysList(S, V)].filter(Boolean).join(" ")
      : `${V && V.joins_day != null ? tr`Validating since ${dayDate(V.joins_day)}.` : tr("Validating now.")}${U ? ` ${seatWords(U, unseatedWho(S, U)).line}` : ""}`,
    left: `Your wallet took your validator off the chain${V && V.left_day != null ? ` on ${dayDate(V.left_day)}` : ""}.`,
    // a lapsed key: in plain words, as Account and the Chain page say it;
    // back by itself (the wallet's signing, or the join rules), or with the
    // next update
    left_roster: rules && rejoinNoVote(R) ? `Your validator rejoined on ${dayDate(R.rejoined_day)} but isn't voting, so it stopped validating again.`
      : rules && cantRejoin(R) ? "Your validator isn't voting, so it can't rejoin by itself."
      : rules && inLine(R) ? `Your key ${IN_LINE_KEY}`
      : `Your key ${V && V.left_day != null ? tr`stopped validating on ${dayDate(V.left_day)}` : "isn't validating"}. ${self ? rejoinsLine(S, false) : tr("It rejoins with the next update.")}`,
    superseded: namesMine(S, V) ? "A newer authorization of this wallet took its place. It names this computer's key." : "A newer authorization of this wallet took its place. It doesn't name this computer's key.",
  }[st] || "";
  // what a validating key does, in one line under it: blocks only where
  // this computer makes them (GET /chain `proposes`)
  const does = st === "in_roster" && !elsewhere && !(U && U.all && !mineSeatedOnly(S, V)) ? (c.proposes ? tr`It makes blocks and votes, and earns ${cur(S)}.` : tr`It votes and earns ${cur(S)}.`) : null;
  const redo = SIGNING && (st === "left" || (st === "superseded" && !namesMine(S, V)));
  const link = named ? null : st === "none" ? (leftOut(S) ? "Details" : notOpen(S) ? null : !SIGNING ? (dailyRegistered(S) ? "Details" : null) : "Authorize") : redo ? "Authorize again" : "Details";
  // not validating as Account marks it, with the calm clock; a key that
  // can't come back by itself, or came back and isn't voting, with the alert
  const mark = elsewhere || (st === "in_roster" && U && U.all && !mineSeatedOnly(S, V)) ? icon("clock", "g dim") : named || st === "in_roster" || st === "collected" || st === "in_block" ? icon("checkc", "g ok") : (redo && st === "superseded") || (self && st === "left_roster" && (rejoinNoVote(R) || cantRejoin(R))) ? icon("alert", "g") : icon("clock", "g dim");
  return { state: st, words, does, link, mark, elsewhere };
}

// Keys: where this computer's chain authorization is, in one line, and the
// way to it (the status above, or the first signature).
export function chainKeysCard(S) {
  const w = chainStanding(S);
  if (!w) return null;
  return h("div.card.mt20.chaincard", h("span.label", tr("The 6529 chain")),
    h("div.chainline", w.mark, h("span", w.words, w.does ? h("span.chaindoes", w.does) : null), w.link ? h("a.linkbtn", { href: "/keys/chain", "data-nav": "" }, w.link) : null));
}
const step = (cls, title, when) => h("div", { class: `step ${cls}` }, h("span.dot", cls === "done" || cls === "ok-final" ? icon("check", "") : null), h("b", title), h("span", when));
