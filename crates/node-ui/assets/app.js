// The page's start: reads the local API, picks the screen from the path
// (UI-SPEC §3), keeps the data fresh, draws the chrome (top bar, phone tab
// bar, footer), keeps the clock ticking and runs the two motion timelines
// (§2.5). Nothing is fetched from anywhere but this validator.

import { appTalks, tellApp, h, s, icon, btn, clear, getJson, postJson, setCsrf, sendChecked, CHECKING, controlError, store, clockText, localDate, localTimeShown, utcHere, currentTimeZone, reducedMotion, frameParam, focusMark, focusAgain, holdState, markDrawn, setLocalTime, localTimeOf, backParent, backButton, navMenu, phoneTabs, importKeyNames, staleStep, tabNote } from "./lib.js";
import { statusTarget, today, certificate, card, firstCertificate, momentDay, derive, machine, isFinal, isTest, testName, orderKeys, networkFirstDay, firstSigned, urgentUpdate, updateAvailable, updateBanner, imageWarning, runningVersion, mixedBanner, releaseShown, backgroundWords, torIsTheWay, torCarries, historyHeld } from "./views.js";
import { network, keys, keysHow, history as historyPage, settings, update, releases as releasesPage, leave, thisMachine, needsYou, deadlineNeeds, reopenWords, signedOutWords, staleWords, startWords, restartWords, nextStartWords } from "./pages.js";
import { welcome, lockKey, authorize, peak, peakFigure, testVersion, signedElsewhere } from "./setup.js";
import { grantPage, resetFlow } from "./grant.js";
import { accountPage } from "./account.js";
import { transactionsPage, familyReads, SEND_PATH } from "./transactions.js";
import { historyPage as yourTransactionsPage, historyReads, fromRead, HISTORY_PATH, HISTORY_READ_MS, RECENT_READ_MS, SHARED_READ_MS, SHARED_RECENT_MS } from "./txhistory.js";
import { waitingPage, WAITING_PATH } from "./waiting.js";
import { cancelPage, CANCEL_PATH } from "./txcancel.js";
import { holdingsReads, identityHolds } from "./holdings.js";
import { chainPage, isChainPath, chainBlockReads, keepsQuery, opensPage } from "./chainpage.js";
import { explorerPage, explorerReads, isExplorerPath, leaveTransaction } from "./explorer.js";
import { netAwardsPage, netReads, isPage as isNetPage } from "./netawards.js";
import { sendPage } from "./send.js";
import { identityPage, identityReads, isIdentityPath, ID_API } from "./identity.js";
import { providersPage, providerReads, isProviderPath } from "./providers.js";
import { assetPage, isAssetPath } from "./assets.js";
import { nftPage, isNftPath } from "./nft.js";
import { modelsPage, modelReads, isModelPath } from "./models.js";
import { signPage, signReads, isSignPath } from "./cosign.js";
import { nonceReads } from "./pending.js";
import { rulesPage, rulesReads, isRulesPath } from "./rules.js";
import { escrowPage, isEscrowPath } from "./escrow.js";
import { claimPage, isHeldPath } from "./held.js";
import { sponsorPage, isSponsorPath } from "./sponsor.js";
import { batchPage, isBatchPath } from "./batch.js";
import { walletPage, walletReads, isWalletPath, walletToIdentity } from "./wallet.js";
import { idPage, idpageReads, isIdPagePath } from "./idpage.js";
import { marketPage, marketReads, isMarketPath } from "./market.js";
import { settlePage, settleReads, isWavesPath, settleBusy } from "./settle.js";
import { DEVICES_PATH } from "./devices.js";
import { chainAuthPage, myWallet, readAuth, authUrl, authRead, authFailed, authEvery } from "./chainauth.js";
import { help, topic, isTopic } from "./explain.js";
import { whatsNewDue, releasesKey } from "./notes.js";
import { TABS, ACTIONS } from "./nav.js";
import { language, languagePicker, languageWarning, tr, useLanguage } from "./language.js";
import { viewOf, accountSwitch, pick, picked, familyTops, accountViews, removePage, allToday, allNote, chainNote, ALL, MAX_ACCOUNTS } from "./family.js";
import { onChainIdentity } from "./chainpaths.js";
import { rosterDue, rosterEvery, chainOf } from "./network.js";

const root = document.getElementById("app");
const html = document.documentElement;
// The build this page's files are from, as the validator stamped the page
// (node-ui assets.rs page_build; rc.20): none from a server that doesn't.
const OWN_BUILD = html.getAttribute("data-build") || null;
// A field the holder typed in keeps its words across redraws (B142,
// lib.js holdState).
root.addEventListener("input", (e) => { const t = e.target; if (t && t.dataset && /^(INPUT|TEXTAREA)$/.test(t.tagName)) t.dataset.typed = "1"; }, true);

const S = {
  session: null, status: null, network: null, keys: null, alerts: null, setup: undefined, cycles: [], details: {},
  fetchedAt: 0, lost: false, flashMsg: null, gf: null, grantPlan: null, lastGrant: null, path: location.pathname,
  // the query of a page that reads one (the explorer's /chain/find?q= and
  // Chain's ?proposer=, rc.19); every other page's is dropped (start)
  search: keepsQuery(location.pathname, location.search) ? location.search : "",
  now() {
    if (!this.status) return Date.now() / 1000;
    const scale = this.status.clock.scale || 1;
    return this.status.now_unix + ((Date.now() - this.fetchedAt) / 1000) * scale;
  },
};

// ---------------------------------------------------------------- theme: dark first; light by the device or the switch
function applyTheme() {
  const t = store("validator.theme");
  const light = t ? t === "light" : !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches);
  html.setAttribute("data-theme", light ? "light" : "dark");
}
if (window.matchMedia) window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", applyTheme);

// The app's private window loses its storage when it closes. Ordinary
// browsers keep independent choices on each device.
const inWindow = () => S.session.app && S.session.admin && S.session.mode === "node";
let saveLocale = Promise.resolve();
async function applyLanguage(choice, save) {
  const browser = typeof navigator === "undefined" ? [] : navigator.languages || [navigator.language];
  if (!await useLanguage(choice, browser, getJson)) return;
  const { locale, labels, selected } = language();
  html.setAttribute("lang", locale);
  html.setAttribute("dir", labels.dir);
  if (!save) return;
  store("validator.language", selected);
  if (inWindow()) {
    saveLocale = saveLocale.then(() => postJson("/api/v1/ui", { language: selected })).catch(() => {
      A.flash("Could not save the language for next time.", true);
    });
  }
  // A help fold's ordinary key contains its wording. Preserve an open
  // explanation across translations when the same topics are still here.
  const folds = () => [...root.querySelectorAll("details.how[data-key]")];
  const topic = (fold) => fold.dataset.key.split(":").slice(0, 3).join(":");
  const previous = folds().map((fold) => ({ topic: topic(fold), open: fold.open }));
  render(true);
  const current = folds();
  if (current.length === previous.length && current.every((fold, i) => topic(fold) === previous[i].topic)) {
    current.forEach((fold, i) => { fold.open = previous[i].open; });
  }
  const picker = document.getElementById("language");
  if (picker) picker.focus({ preventScroll: true });
}

// ---------------------------------------------------------------- data
const last = {};
function due(name, ms) {
  const t = Date.now();
  if (!last[name] || t - last[name] >= ms) { last[name] = t; return true; }
  return false;
}
// One request per endpoint at a time (rc.25). The page refreshes every
// second, and a read came due again while the one before still waited (a
// day's detail or the cycles behind a long pass, up to READ_PATIENCE_MS),
// so the same read was asked again and again. Each one the browser gave
// up on still holds one of the validator's 64 connections until its
// handler ends, and once all 64 are held even the app's check of the
// service is answered "busy". Now a read whose last request hasn't
// answered isn't sent again. A forced one (after a change) is sent once
// that request ends, so it reads after the change; forced reads that
// come meanwhile share it.
const pending = {};
const queued = {};
function once(name, ask, force) {
  const before = pending[name];
  if (before && !force) return null;
  if (before && queued[name]) return queued[name];
  const q = before ? before.then(() => { delete queued[name]; return ask(); }) : ask();
  if (before) queued[name] = q;
  const done = q.then(() => {}, () => {}).then(() => { if (pending[name] === done) delete pending[name]; });
  pending[name] = done;
  return q;
}

async function loadSession() {
  const was = S.session;
  S.session = await getJson("/api/v1/session");
  setCsrf(S.session.csrf);
  if (!was) await applyLanguage(inWindow() ? S.session.language : store("validator.language"), false);
  // Signed in before, not now: the validator restarted (sessions live in
  // its memory), or the sign-in expired or made room for newer ones
  // (LB19). Say so, with the way back in the system's words
  // (controls that silently answered 403 after a restart).
  if (was && was.admin && !S.session.admin) S.sessionLost = true;
  if (S.session.admin) S.sessionLost = false;
  // The page this tab reloaded to after an update (checkBuild): signed in
  // before it, so the strip says why it isn't now (rc.20: testers read the
  // update's restart as something they had done).
  if (!was) {
    const note = tabNote(UPDATED);
    if (note != null) {
      tabNote(UPDATED, null);
      if (note === "in" && !S.session.admin) { S.sessionLost = true; S.updated = true; }
    }
  }
  // This browser's key names from before go to the validator once (rc.20).
  if (S.session.admin && !S.namesImported) {
    S.namesImported = true;
    importKeyNames(S).then((n) => { if (n) render(true); }, () => {});
  }
  checkBuild(was);
  // The theme the node keeps (B147: the app's window forgot dark mode
  // when it closed, and this page's own storage belongs to its address,
  // which rc.8's port of its own changes once): this browser follows it.
  if (Object.prototype.hasOwnProperty.call(S.session, "theme")) {
    const t = S.session.theme === "light" || S.session.theme === "dark" ? S.session.theme : null;
    if ((store("validator.theme") || null) !== t) { store("validator.theme", t); applyTheme(); }
  }
}

// ---------------------------------------------------------------- an update under an open page (rc.20)
// A tab left open across an update kept the release before's page, with
// the new release's number in its header (the header reads the service).
// The session names the build now served: when it isn't this page's, the
// page reloads once, noting the build in this tab so it can never loop;
// where that would lose what the holder is doing, or it already reloaded
// for that build, one line asks instead (sessionStrip).
const RELOADED = "validator.reloadedFor";
const RELOADED_AT = "validator.reloadedAt";
const UPDATED = "validator.updatedAway";
// A validator from before rc.20 says no build: this page is newer than it
// (Go back), and the reload goes to that release's own page.
const OLDER = "before-0.1.0-rc.20";
function checkBuild(was) {
  const served = !S.session ? null : Object.prototype.hasOwnProperty.call(S.session, "page_build") ? S.session.page_build : OLDER;
  if (!OWN_BUILD || !served || served === OWN_BUILD) { S.stale = null; return; }
  S.stale = served;
  if (S.reloading) return;
  S.updated = true;
  const canNote = tabNote("validator.probe", "1") === "1";
  const at = Number(tabNote(RELOADED_AT)) || 0;
  const step = staleStep(OWN_BUILD, served, { busy: busyHere(), tried: tabNote(RELOADED), canNote, recent: Date.now() - at < RELOAD_GAP });
  if (step !== "reload") return;
  reloadTo(served, !!(was && was.admin) || !!S.sessionLost || !!(S.session && S.session.admin), true);
}
// At most one reload by itself a minute, even if builds alternate.
const RELOAD_GAP = 60000;
// Notes the build first, and reloads by itself only once the note is
// kept: a tab that can't keep it shows the line instead (no loop).
function reloadTo(served, signedIn, auto) {
  const kept = tabNote(RELOADED, served) === served && tabNote(RELOADED_AT, String(Date.now())) != null;
  if (auto && !kept) return;
  tabNote(UPDATED, signedIn ? "in" : "out");
  S.reloading = true;
  location.reload();
}
// What a reload would lose: words typed and not saved, a box or an editor
// open, a wallet's step under way, a plan for the wallet or a key made
// and not yet authorized.
function busyHere() {
  const typed = [...root.querySelectorAll("input, textarea")].some((f) => f.dataset && f.dataset.typed && String(f.value || "") !== String(f.dataset.drawnValue == null ? "" : f.dataset.drawnValue));
  const under = (x, idle) => !!(x && x.phase && !idle.includes(x.phase));
  return typed || !!S.naming || !!S.keyEdit || !!S.resumeConfirm || !!S.freshKey || (S.path.startsWith("/grant") && !!S.grantPlan) || under(S.gf, ["connect", "done"]) || under(S.send, ["idle"]) || under(S.cauth, ["idle"]) || under(S.idf, ["idle"]) || under(S.esc, ["idle"]) || under(S.held, ["idle"]) || under(S.pvf, ["idle"]) || under(S.mdf, ["idle"]) || settleBusy(S);
}

function wants() {
  const p = S.path;
  return {
    cycles: p === "/" || p.startsWith("/keys") || p === "/history" || p === "/alerts" || p === "/network" || p.startsWith("/leave") || p.startsWith("/certificate") || p.startsWith("/card") || p === "/settings" || p === "/this",
    detail: /^\/(certificate|card)\/(\d+)$/.exec(p),
  };
}

async function refresh(force) {
  if (!S.session) return;
  // A page that can only look still asks for the session, which every
  // caller may read, so it sees an update and a new sign-in (rc.20).
  if (!S.session.reads) { if (force || (!pending.session && due("session", 30000))) await once("session", loadSession, force).catch(() => {}); return render(); }
  const node = S.session.mode === "node";
  const fast = S.status && S.status.clock.scale > 1;
  const jobs = [];
  const get = (name, path, ms, apply, onErr) => {
    if (!force && pending[name]) return;
    if (force || due(name, ms)) jobs.push(once(name, () => getJson(path), force).then(apply, (e) => { if (e.status === 401) S.session.reads = false; if (onErr) onErr(e); }));
  };
  // Setup once, and again after a change to the settings (the
  // Access switch still showed off after "Saved").
  if (S.setup === undefined || S.setupStale) { S.setupStale = false; last.setup = 0; get("setup", "/api/v1/setup", 600000, (v) => { S.setup = v; }, () => { if (S.setup === undefined) S.setup = null; }); }
  if (node && (force || (!pending.status && due("status", fast ? 2000 : 5000)))) {
    const before = S.lost ? null : S.status && S.status.release;
    try {
      S.status = await once("status", () => getJson("/api/v1/status"), force);
      // Back after an outage, or another release: the session at once, so
      // an update shows in seconds, not at the next half minute (rc.20).
      if (S.lost || (before && before !== S.status.release)) last.session = 0;
      // Its current key first (views.js orderKeys).
      S.status.keys = orderKeys(S.status.keys);
      S.fetchedAt = Date.now();
      S.lost = false;
    } catch (e) {
      if (e.status === 401) S.session.reads = false;
      else S.lost = true;
      return render();
    }
  }
  const t = S.status ? S.status.today : null;
  const w = wants();
  // What the validator service is doing while it gets ready (rc.7;
  // run/progress.json, the app's Starting screen's own file): read while
  // Tor, Ethereum or the history isn't there yet; none (404) is no file.
  const st0 = S.status;
  // B145: also through the whole join (history_stage), so a restart's
  // notice stays on Today until the history is in.
  // The node's own answers (tor.use, data.history_held): also while the
  // history is imported and checked.
  const starting = !!st0 && ((torIsTheWay(st0) && !torCarries(st0)) || st0.data.anchor_number == null || !historyHeld(st0));
  // Always, once a minute: the program's own word for what it is
  // (run/progress.json `build_kind`), for a mixed
  // install's strip (views.js mixedBanner), and whether a service manager
  // started this run (`under_service`; absent from an older node), for the
  // NO_PEERS advice (pages.js restartAdvice).
  if (node) get(starting ? "progress" : "build", "/api/v1/progress", starting ? 5000 : 60000, (v) => {
    S.build = v ? { kind: v.build_kind || null, development: v.development || null, release: v.release || null, under_service: typeof v.under_service === "boolean" ? v.under_service : null } : null;
    S.progress = starting ? v : null;
  }, () => { S.progress = null; });
  if (!starting) S.progress = null;
  if (node) get("network", "/api/v1/network", fast ? 4000 : 15000, (v) => { S.network = v; });
  // The 6529 chain (rc.16): read where its pages show it. A
  // node without the chain answers 404, and Account says the chain isn't
  // here. Keys shows one line of it, and Chain this validator's work on it
  // (rc.18), so both read the chain, this computer's wallet and its
  // authorization too.
  // Network awards (rc.18) reads its own: netawards.js netReads.
  const netPath = isNetPage(S.path);
  if (node && netPath) netReads(S, get);
  // The Network page's health shows the 6529 chain's today (health.js):
  // the chain view alone, no wallet.
  if (node && S.path === "/network") get("chain", "/api/v1/chain", 15000, (v) => { S.chain = v; }, (e) => { if (e && e.status === 404) S.chain = null; });
  // The chain's roster of today, or of the head's day while the head holds
  // no record of today (rc.26): the validators and accounts Network counts
  // and lists (network.js chainRosterOf). A node without the route, or
  // without the chain, answers 404: its own list, said as known here.
  // When it is asked, and how often: network.js rosterDue and rosterEvery
  // (a day's roster is fixed once the chain holds it; again the next day,
  // or for a relaunched chain; each minute while the chain catches up).
  // Today and the certificate too: the ring's list of identities is the
  // chain's (views.js dayMeterModel, 0.31.1).
  if (node && (S.path === "/" || S.path === "/network" || /^\/certificate\//.test(S.path)) && rosterDue(S)) get("chainRoster", "/api/v1/chain/roster", rosterEvery(S), (v) => { S.chainRoster = v; S.chainRosterOf = chainOf(S); }, (e) => { if (e && e.status === 404) S.chainRoster = null; });
  const awardsPath = (S.path.startsWith("/awards") && !netPath) || S.path === "/account" || S.path === SEND_PATH, keysPath = S.path === "/keys/chain" || S.path === "/keys" || isChainPath(S.path);
  // Identity (rc.27): this validator's wallet (as Account reads it), then
  // its identity from the chain's identity routes (identity.js).
  // The identity page (idpage.js): /identity, /wallet (opened at its
  // wallets) and another identity's page, with Identity's reads and its own.
  // A Wallet page with no wallet on this computer may be the identity
  // page's (wallet.js walletToIdentity): the same reads, on a fresh load too.
  const idPage1 = isIdPagePath(S.path) || walletToIdentity(S);
  const idPath = isIdentityPath(S.path) || idPage1;
  // Escrow's, Claim's, the fee sponsors' and the batch payment's screens
  // (escrow.js, held.js, sponsor.js, batch.js) need the chain's state, as
  // Identity's do.
  const escPath = isEscrowPath(S.path) || isHeldPath(S.path) || isSponsorPath(S.path) || isBatchPath(S.path);
  // Chain's day of blocks (rc.18): a window of slots at a time
  if (node && isChainPath(S.path)) chainBlockReads(S, get);
  // The day's TDH on the chain (rc.25, dayline.js): Today's and Chain's
  // line of steps. A node without the route answers 404: no line.
  // The certificate too: its record's one time state is the dayline's
  // (views.js dayTime; 1 Dec). Network too: the day's tally on
  // the chain beside what this validator sees on the day's TDH card
  // (0.31.0).
  if (node && (S.path === "/" || S.path === "/network" || /^\/certificate\//.test(S.path) || isChainPath(S.path))) get("chainDays", "/api/v1/chain/days", 15000, (v) => { S.chainDays = v; S.chainDaysStale = false; }, (e) => { S.chainDaysStale = true; if (e && e.status === 404) S.chainDays = null; });
  // the block explorer's pages under Chain (rc.19)
  if (node && isExplorerPath(S.path)) explorerReads(S, get);
  if (node && idPath) identityReads(S, get);
  // Every change this browser sent and still counts as on its way, asked
  // about on any page (pending.js nonceReads, the identity pages' own key):
  // its number is known used or free without a visit to its page.
  if (node) nonceReads(S, get);
  // Signing requests, signing rules and shared accounts (rule version 9:
  // cosign.js, rules.js), each with the chain view and the wallet it needs,
  // drawn again when what they read changes.
  if (node && isSignPath(S.path)) signReads(S, get, () => { lastKey = ""; });
  if (node && (isRulesPath(S.path) || idPath || S.path === "/transactions")) rulesReads(S, get, () => { lastKey = ""; });
  // The 6529 wallet (DESIGN.md Part C, wallet.js): its rules and balance.
  const wlPath = isWalletPath(S.path);
  if (node && (wlPath || idPage1)) walletReads(S, get, () => { lastKey = ""; });
  if (node && idPage1) idpageReads(S, get, () => { lastKey = ""; });
  // The 6529 NFT market (rule version 14, market.js): its own reads, the
  // chain view among them, and a redraw when an answer changes the page.
  if (node && isMarketPath(S.path)) marketReads(S, get, () => { lastKey = ""; });
  // The waves' results ready to settle (rule version 7, settle.js): the
  // due list, the fee of each one's next request, each sent request
  // followed to its block; drawn again when what they read changes.
  if (node && isWavesPath(S.path)) settleReads(S, get, () => { lastKey = ""; });
  if (node && (awardsPath || keysPath || idPath || escPath || wlPath)) {
    const gone = (k) => (e) => { if (e && e.status === 404) S[k] = null; };
    // When the chain read last answered (S.chainAt; 0 after a failure): the
    // Wallet tab settles a payment only while it is up (wallet.js chainTime).
    get("chain", "/api/v1/chain", 5000, (v) => { S.chain = v; S.chainAt = Date.now(); }, (e) => { S.chainAt = 0; gone("chain")(e); });
    // The wallet's authorization, asked as soon as the wallet is known, in the
    // same refresh (the page shows "Reading" until then). Only a 404 means
    // "no authorization". Any other failure, the engine's 503 while it has
    // no read yet among them (C2), leaves it unread ("Reading the 6529
    // chain."), never a first signature, and it's asked again every 5 s
    // (chainauth.js readAuth, cut gate check 17).
    const first = () => { const w = myWallet(S); if (w && S.chainAuth === undefined && !S.chainAuthAsked) { S.chainAuthAsked = true; return readAuth(S, w); } };
    get("awards", "/api/v1/awards", 10000, (v) => { S.awards = v; return first(); }, (e) => { gone("awards")(e); return first(); });
    if (awardsPath) get("awardsDays", "/api/v1/awards/days", 60000, (v) => { S.awardsDays = v; }, gone("awardsDays"));
    if (awardsPath) get("transfers", "/api/v1/transfers?limit=20", 5000, (v) => { S.transfers = v; }, gone("transfers"));
    get("chainMe", "/api/v1/chain/me", 60000, (v) => { S.chainMe = v; return first(); }, (e) => { if (e && e.status === 404) S.chainMe = null; return first(); });
    // then every 30 s: the wallet the node names for this computer
    // (chain/me), else its awards' account, asked by its address, as the
    // route needs
    const wallet = myWallet(S);
    if (wallet && S.chainAuthAsked) get("chainAuth", authUrl(wallet), authEvery(S), (v) => authRead(S, v), (e) => authFailed(S, e));
    // A sent transfer, followed to final every 3 seconds.
    const sent = /^\/awards\/send\/(0x[0-9a-fA-F]{1,64})$/.exec(S.path);
    if (sent) get(`tx:${sent[1]}`, `/api/v1/transfers/${sent[1]}`, 3000, (v) => { (S.sendTx || (S.sendTx = {}))[sent[1]] = v; }, (e) => { if (e && e.status === 404) (S.sendTx || (S.sendTx = {}))[sent[1]] = null; });
  }
  // W10 (13 Nov): Settings › Privacy's "Hide which blocks are
  // mine" and the privacy help page give its upload from the rule in force
  // (GET /chain's hide_block_turns_upload), so a later blockMaxHomeBytes
  // moves the figure. Until it comes, or from a node without the chain,
  // they give rule version 1's (views.js hideUpload).
  if (node && !(awardsPath || keysPath) && !(S.status && S.status.mode === "rack") && (S.path === "/settings" || S.path === "/help/privacy")) {
    get("chain", "/api/v1/chain", 60000, (v) => { S.chain = v; }, (e) => { if (e && e.status === 404) S.chain = null; });
  }
  // The asset screens check a draft against the chain's network and name
  // its currency (assets.js), and list this validator's wallet's assets;
  // they read the rest themselves.
  // The 6529 NFT's screens likewise (nft.js).
  if (node && (isAssetPath(S.path) || isNftPath(S.path))) {
    get("chain", "/api/v1/chain", 5000, (v) => { S.chain = v; }, (e) => { if (e && e.status === 404) S.chain = null; });
    get("chainMe", "/api/v1/chain/me", 60000, (v) => { S.chainMe = v; }, (e) => { if (e && e.status === 404) S.chainMe = null; });
  }
  // Transactions and its own lists, All your transactions and Waiting for
  // you, read alike: the chain, GET ops, this wallet's identity and the
  // families' reads.
  const txPage = S.path === "/transactions" || S.path === HISTORY_PATH || S.path === WAITING_PATH || S.path === CANCEL_PATH;
  // Transactions names the chain's currency, and says when the chain
  // isn't here or isn't running: drawn again when either changes.
  if (node && txPage) {
    const was = txChain(S.chain);
    get("chain", "/api/v1/chain", 60000, (v) => { S.chain = v; if (txChain(v) !== was) lastKey = ""; }, (e) => { if (e && e.status === 404) { S.chain = null; if (was !== "none") lastKey = ""; } });
  }
  // Transactions lists a family's entry only while the chain's rules run
  // its operation (GET id/ops, lib.js opsOpen): drawn again when that list
  // changes.
  if (node && txPage) {
    const was = opsKey(S.idv && S.idv.ops);
    get("id:ops", `${ID_API}/ops`, 60000, (v) => { (S.idv || (S.idv = { tx: {} })).ops = v.data; if (opsKey(v.data) !== was) lastKey = ""; }, () => {});
    // and each family's own reads, for its entries and waiting items
    // (transactions.js familyReads): as the page opens, then each minute
    familyReads(S, get, () => { lastKey = ""; });
  }
  // This computer's own transactions (txhistory.js): on All your
  // transactions, with the day before which received ratings may be
  // missing, and less often on Transactions for its newest few.
  if (node && S.path === HISTORY_PATH) { historyReads(S, get, () => { lastKey = ""; }, HISTORY_READ_MS, SHARED_READ_MS); fromRead(S, get, () => { lastKey = ""; }); }
  if (node && S.path === "/transactions") historyReads(S, get, () => { lastKey = ""; }, RECENT_READ_MS, SHARED_RECENT_MS);
  // This wallet's identity, for Transactions (Create an identity only
  // without one); and from rule version 7, when an identity holds what its
  // wallets hold, its total and each wallet's part for Account and what is
  // left in it for Transactions (holdings.js). Drawn again when they change.
  if (node && (txPage || ((S.path === "/account" || S.path === "/awards") && identityHolds(S)))) holdingsReads(S, get, () => { lastKey = ""; });
  // 6529 AI's providers (providers.js): whether this node's rule set runs
  // their transactions (GET ops), for their screens; on a change's own
  // page, where it is. Drawn again when they change. Transactions reads
  // GET ops above, as every family's entries do.
  if (node && isProviderPath(S.path)) providerReads(S, get, () => { lastKey = ""; });
  // 6529 AI's model list (models.js): the same, for its two screens.
  if (node && isModelPath(S.path)) modelReads(S, get, () => { lastKey = ""; });
  // Tor speed: the node's test, read where the Network page
  // shows it, every 2 s while one runs. A node without the test answers
  // 404 and the page shows no button (torspeed.js).
  if (node && S.path === "/network") get("tor_speed", "/api/v1/tor_speed", S.torSpeed && S.torSpeed.state === "RUNNING" ? 2000 : 30000, (v) => { S.torSpeed = v; }, (e) => { if (e && e.status === 404) S.torSpeed = null; });
  get("keys", "/api/v1/keys", fast ? 4000 : 15000, (v) => { S.keys = v; });
  if (node && t !== null && w.cycles) get("cycles", `/api/v1/cycles?from=${t - 40 > 0 ? t - 40 : 0}&to=${t}`, fast ? 6000 : 60000, (v) => { S.cycles = v; });
  if (node && (S.path === "/history" || S.path === "/alerts")) get("alerts", "/api/v1/alerts", fast ? 2000 : 10000, (v) => { S.alerts = v; });
  // The releases and their full notes (docs/releases-feed.md section 9),
  // from the node only: on Update, on Release notes, and on Today while
  // What's new is due. A node before rc.13 has none (404): summaries only.
  // Its fingerprint, not the notes, goes in the redraw key.
  if (node && (S.path === "/update" || S.path === "/releases" || (S.path === "/" && whatsNewDue(S)))) {
    get("releases", "/api/v1/releases", 60000, (v) => { S.releases = v; S.releasesKey = releasesKey(v); }, () => { if (S.releases === undefined) { S.releases = null; S.releasesKey = "none"; } });
  }
  if (force || (!pending.session && due("session", 30000))) jobs.push(once("session", loadSession, force).catch(() => {}));
  // A day the node checked from its history checkpoint has no record to
  // ask for yet (B93: NetworkView.newest_agreed).
  const nwa = S.network && S.network.newest_agreed;
  const chainDay = nwa && S.network.newest_agreed_checkpoint != null ? nwa.cycle_day : null;
  const dd = w.detail ? Number(w.detail[2]) : null;
  const inStatus = dd != null && !!S.status && (S.status.cycles || []).some((c) => c.day === dd);
  if (node && w.detail && (inStatus || (S.network && dd !== chainDay))) get(`detail${w.detail[2]}`, `/api/v1/cycles/${w.detail[2]}`, fast ? 4000 : 30000, (v) => { S.details[v.record.day] = v; }, () => {});
  // Keys: the other computers' last seven days, from their daily reports
  // (B24, B47), from a node that doesn't list them itself
  // (KeysView.account_keys, B90), and only days it holds a record of.
  if (node && t !== null && S.path.startsWith("/keys") && !(S.keys && (S.keys.account_keys || []).length)) {
    const held = new Set([...((S.status && S.status.cycles) || []), ...(S.cycles || [])].map((r) => r.day));
    for (let day = t - 6; day <= t; day++) if (held.has(day)) get(`detail${day}`, `/api/v1/cycles/${day}`, day === t ? 60000 : 600000, (v) => { S.details[day] = v; }, () => {});
  }
  if (node && t !== null && S.path === "/") {
    // The ring's accounts for today and yesterday, for its card
    // (CycleDetail.accounts), and its k without A6 (votes_by_root); at once
    // when the record's certificate moved on from the detail's.
    for (const day of [t, t - 1]) {
      const rec = S.status.cycles.find((c) => c.day === day);
      if (rec) get(`detail${day}`, `/api/v1/cycles/${day}`, detailStale(S, rec) ? 3000 : 30000, (v) => { S.details[day] = v; }, () => {});
    }
  }
  if (jobs.length) await Promise.allSettled(jobs);
  if (await follow()) return;
  render();
}

// The Authorize step moves on by itself once the node has an authorization
// this page didn't sign (setup.js signedElsewhere): the app's window while
// the browser signs, or any page while another device does. Everything is
// read again first, as after this page's own signature (A.granted), so
// "You're a validator." opens with the grant's number and time.
let following = false;
async function follow() {
  if (following || S.path !== "/setup/authorize" || !signedElsewhere(S)) return false;
  following = true;
  try { await refresh(true); } catch (_) { /* the peak shows what is known */ }
  following = false;
  S.peakCount = null;
  go("/setup/done", true);
  return true;
}

// What Transactions shows of the chain: its currency and whether it runs.
const txChain = (c) => (c === null ? "none" : c ? `${c.currency && c.currency.symbol} ${c.state}` : "");
// The operations the chain's rules run (GET id/ops), as one string to compare.
const opsKey = (o) => (o && Array.isArray(o.ops) ? o.ops.map((x) => x && x.name).join(",") : "");

// ---------------------------------------------------------------- actions
const A = {
  rerender() { render(true); },
  update() { render(true); },
  refresh: () => refresh(true),
  go,
  // A change whose answer didn't arrive says "It may have gone through;
  // checking." while the page finds out (lib.js sendChecked), and then
  // what it found, never "That didn't work." for a change that went
  // through.
  async control(command, okText) {
    try {
      const r = await sendChecked(command, {
        checking: () => { S.flashMsg = [false, CHECKING]; render(true); },
        reread: async () => { await refresh(true); return S.lost ? null : S.status; },
        before: S.status,
      });
      S.flashMsg = okText ? [false, okText] : r && r.reply === "configured" && r.warnings && r.warnings.length ? [false, warningWords(r.warnings[r.warnings.length - 1])] : null;
      if (command && command.command === "configure") S.setupStale = true;
      await refresh(true);
      return r || {};
    } catch (e) {
      S.flashMsg = [true, controlError(e, reopenWords(machine(S)))];
      if (e && (e.status === 401 || e.status === 403)) await once("session", loadSession, true).catch(() => {});
      render(true);
      return null;
    }
  },
  flash(text, bad) { S.flashMsg = [!!bad, text]; render(true); },
  // "Shown once" on any browser: the node keeps the day (session's
  // moment_seen); a page that can only look keeps it in this browser.
  momentSeen(day) {
    if (S.session) S.session.moment_seen = day;
    if (S.session && S.session.admin) postJson("/api/v1/ui", { moment_seen: day }).catch(() => {});
  },
  // The node's answer first, then the peak: its count and the grant's
  // time are read once and never change under the ceremony
  // ("one of the first 4" during the motion, 5 at its end; 00:04, then
  // 00:00 after a reload).
  async granted(g) {
    if (S.path === "/setup/authorize") {
      try { await refresh(true); } catch (_) { /* the peak shows what is known */ }
      S.peakCount = null;
      go("/setup/done", true);
    } else {
      render(true);
      refresh(true);
    }
    return g;
  },
};
window.addEventListener("validator:rerender", () => render(true));
// The 6529 Validator app's word on Update now's install (crates/app
// update.rs Told: installing, waiting for today's vote, the release kept
// for going back, why the last press installed nothing): kept, and drawn
// when it changes. The app says it after each of its looks at the node.
window.appUpdate = (v) => {
  const was = JSON.stringify(S.appUpd || null);
  S.appUpd = v && typeof v === "object" ? v : null;
  if (JSON.stringify(S.appUpd) !== was) render(true);
};
// The shield is drawn for the width it opens at: crossing the phone width
// redraws it, so its words never shrink below 12 px (SVG
// text at 7.9 px after a resize to 390).
let wasNarrow = window.innerWidth <= 760;
window.addEventListener("resize", () => {
  const n = window.innerWidth <= 760;
  if (n !== wasNarrow) { wasNarrow = n; render(true); }
});

// ---------------------------------------------------------------- the chrome
// No leading dot, and short enough that the bar's right end never moves
// (B60: the old line began with a stray dot and pushed
// the pill past the edge).
const PILL = {
  ok: ["ok", "checkc", "All good"], busy: ["busy", "busy", "Getting ready"], need: ["need", "alert", "Needs you"], ready: ["ok", "checkc", "Ready"],
  // The page can't reach the validator (a
  // green "All good" beside "Lost touch").
  lost: ["need", "alert", "Not answering"],
  // Grey, and says it needs nothing ("Held back" read as
  // an error; "Differs" said nothing to a holder).
  // The bar shows the short form (the fourth word), the whole one on hover
  // and to a screen reader: the long one ran the bar 123 px past its edge
  // at 1440 (B60).
  // "Held back · nothing to do" read as stuck, or as a
  // shrug; grey, and the day it is.
  held: ["calm", "ring", "Held back today", "Held back"], calm: ["calm", "ring", "Not signed today"], differs: ["calm", "ring", "Signed another result", "Other result"],
  // Right after authorizing ("Getting ready" beside
  // "You're a validator."): setup.js's peak sets status "authorized".
  authorized: ["ok", "checkc", "Authorized"],
  test: ["busy", "info", "Test network"], setup: ["busy", "ring", "Not signing yet"], wait: ["calm", "ring", "Waiting"],
  paused: ["calm", "pause", "Paused"], toroff: ["need", "alert", "Tor off"], stopped: ["calm", "stop", "Stopped"],
};
// word: the state's own word where the pill's default is wrong for the
// moment ("No vote today" at 00:35 for the day before).
function statusPill(k, word) {
  const m = PILL[k] || PILL.ok;
  // Where the bar has no room for its words (a phone during setup), the
  // pill is its glyph and the words stay its name.
  const w = word ? tr(word) : tr(m[2]);
  const short = !word && m[3] ? tr(m[3]) : null;
  return h("a", { class: `status ${m[0]}`, href: statusTarget(k), "data-nav": "", "aria-label": w, title: w }, icon(m[1]), h("span.sword", short || w));
}
// The release under the name (rc.10: testers asked which one they
// run, and the Mac's menu-bar logo disagreed with the page); the app's and
// the service's when they differ (views.js releaseShown). Where the name
// gives way to the mark (900 px and under), the ≡ menu says it.
const brand = () => {
  const r = releaseShown(S);
  return h("a.brand", { href: "/", "data-nav": "" }, h("img.glyph", { src: "/assets/glyph-6529.svg", alt: "" }),
    h("span.word", h("span.wname", "6529 Validator"), r ? h("span", { class: `ver${r.differs ? " differs" : ""}`, title: r.title }, r.lines.map((l) => h("span", l))) : null));
};
// The machine chip opens this machine's status (B59), with a dot in
// the status pill's colours: signed, getting ready or waiting, needs you.
// Where the bar has no room for the name, the glyph alone (.noname), the
// name its tooltip and its accessible name.
const machinePill = (O, cls, dot) => h("a", { class: `machine${cls ? " " + cls : ""}`, href: "/this", "data-nav": "", title: O.device, "aria-label": `${O.device}: status` },
  dot ? h("i", { class: `mdot ${(PILL[dot] || PILL.ok)[0]}`, "aria-hidden": "true" }) : null, icon(O.icon, ""), h("span.mname", O.device));

// The tab a screen sits under: its own, or Today's for the Certificate
// (14 Nov 2026: Chain and Account took its tab, and the day's TDH
// result is Today's story).
const onTab = (on) => (on === "cert" ? "home" : on);

// One top bar on every screen, setup and flows included (B60: the
// machine chip moved from the left to the right between screens). Its
// places never change: at the left the mark and "6529 Validator" (
// as the card, installer and README name it); then the
// screens' tabs (nav.js), or during setup its steps in the same place; at
// the right, always in this order, the time, the validator's state, this
// machine and ≡, whose list starts with Help (9 Nov: ≡ took the
// Help button's place, so the bar is no wider than before). The bar shows
// what it has room for, measured in the bar itself (fitBar): where the
// tabs don't fit, ≡'s list starts with the pages. On a phone the machine
// is its glyph, the state its glyph while setup's steps take the room
// (app.css, "the top bar").
function topbar(T, d) {
  const O = machine(S);
  const st = S.status;
  // The date, time and width follow one instant on the validator's clock.
  // After losing contact, keep the date and time of the last answer.
  const clockAt = S.lost && st ? st.now_unix : S.now();
  const clockWords = () => [h("b", { id: "clockdate" }, localDate(clockAt)), " ", h("span", { id: "clocktime" }, S.lost ? lastHeard(clockAt) : clockText(clockAt))];
  // As wide as its widest words: UTC alone, or this computer's time too.
  const clock = st ? h("div", { class: utcHere(clockAt) ? "clock" : "clock local" }, clockWords()) : null;
  const day = st ? st.today : null;
  // One rose element per screen: no nav dot while a rose banner says it. The urgent-update strip outranks the deadline's.
  // The deadline needs the holder once a newer release is listed (pages.js
  // deadlineNeeds: "Needs you" with nothing to install).
  const need = T.noDot ? 0 : needsYou(st ? st.alerts : []) + (st && deadlineNeeds(S) && !urgentUpdate(S) ? 1 : 0);
  // A newer release: a blue dot on Settings, and the notice where the bar
  // has room (updateNotice). Never on Update itself.
  const upd = st && updateAvailable(S) && S.path !== "/update" ? st.update.latest : null;
  // The pill says it on Update too ("All good" there
  // beside Today's "Update available").
  const updPill = st && updateAvailable(S) ? st.update.latest : null;
  // The tabs wait while setup runs, and on the grant page alone (no node
  // behind it): they would lead nowhere yet.
  const off = T.setup != null || !st;
  // One tab, in the bar and in ≡'s list alike.
  const tab = (t) => {
    if (off) return h("span", { class: "off", "aria-disabled": "true" }, tr(t.label));
    const on = onTab(T.on) === t.key;
    // The badge in words (a lone number).
    // Where the bar is narrow its words give way to the number (B60).
    return h("a", { href: t.route, "data-nav": "", "data-tab": t.key, class: on ? "on" : null, "aria-current": on ? "page" : null }, tr(t.label),
      t.key === "history" && need ? h("span.count", String(need), h("span.cwords", tr` ${need === 1 ? "needs" : "need"} you`)) : null,
      t.key === "settings" && upd ? updDot(upd) : null);
  };
  let mid;
  if (T.setup != null) {
    const parts = [];
    ["Welcome", "Your key", "Authorize"].forEach((n, i) => {
      if (i) parts.push(h("span.bar"));
      parts.push(h("span", { class: i < T.setup ? "done" : i === T.setup ? "on" : null, "aria-current": i === T.setup ? "step" : null }, h("i", i < T.setup ? icon("check", "gi") : String(i + 1)), h("b", tr(n))));
    });
    mid = h("nav.stepper", { "aria-label": tr`Setup, step ${T.setup + 1} of 3` }, parts);
  } else {
    // a page without a tab names itself where the tabs give way to the menu
    // (Update's crumb)
    mid = [h("nav.nav", { "aria-label": tr("Screens") }, TABS.map(tab)), T.crumb ? h("span.crumb", T.crumb) : null, upd ? updateNotice(upd) : null];
  }
  // The pill follows Today's state and its word (the
  // release-night pill said Waiting, Ready or All good with the headline).
  // 0.31.7: with two or more accounts here, the pill is the whole
  // computer's, on Today too, whichever account it
  // shows.
  const fam = T.setup == null && (!T.status || onTab(T.on) === "home") ? familyTop() : null;
  const home = !fam && !T.status && d ? homeTop(d) : null;
  const status = S.lost ? "lost" : fam ? fam.status : T.status || (home ? home.status || "ok" : "ok");
  const word = S.lost ? null : fam ? fam.pillWord : T.status ? T.pillWord : home ? home.pillWord : null;
  // No pill while setting up ("Not signing yet"
  // on the first screen read as a fault); the stepper says where it is.
  // A newer release on a quiet day: the pill says so and opens Update
  // (a blue dot by Settings was the only sign).
  const pill = st && T.setup == null ? (updPill && status === "ok" && !S.lost ? h("a", { class: "status busy updpill", href: "/update", "data-nav": "", "aria-label": tr`Update available: ${updPill}`, title: tr`${updPill} is available` }, icon("down"), h("span.sword", tr("Update available"))) : statusPill(status, word)) : null;
  // What the bar shows, for the app's own screens, which draw the same bar
  // (barState; 9 Nov 2026: their header changed between screens).
  // The same tabs too: History's count (with no rose banner beside it
  // there) and Settings' dot.
  const pm = PILL[status] || PILL.ok;
  S.barState = {
    pill: !pill ? null : updPill && status === "ok" && !S.lost ? { kind: "busy", icon: "down", word: tr("Update available"), title: tr`${updPill} is available`, href: "/update" }
      : { kind: pm[0], icon: pm[1], word: tr((!word && pm[3]) || word || pm[2]), title: tr(word || pm[2]), href: statusTarget(status) },
    machine: { name: O.device, icon: O.icon, dot: st ? pm[0] : null },
    need: off ? 0 : needsYou(st ? st.alerts : []) + (st && deadlineNeeds(S) && !urgentUpdate(S) ? 1 : 0),
    update: off ? null : updPill,
  };
  if (S.menuPath !== S.path) { S.menuOpen = false; S.menuPath = S.path; }
  if (S.acctPath !== S.path) { S.acctOpen = false; S.acctPath = S.path; }
  // 0.31.7, the family pack: the account switch after the mark, where this
  // computer signs for two or more accounts;
  // none while setting up, and none on the grant page.
  const sw = T.setup == null && st && S.session.mode === "node" ? accountSwitch(S, { open: !!S.acctOpen, toggle: toggleAcct, choose: chooseAcct }) : null;
  // While setting up, the list's pages are the setup's steps (it listed Today, Keys and History, which can't be used yet).
  const pages = T.setup != null
    ? [["/setup/welcome", "Welcome"], ["/setup/key", "Your key"], ["/setup/authorize", "Authorize"]].map(([href, n], i) => i <= T.setup ? h("a", { href, "data-nav": "", class: i === T.setup ? "on" : null, "aria-current": i === T.setup ? "step" : null }, `${i + 1}. ${tr(n)}`) : h("span", { class: "off", "aria-disabled": "true" }, `${i + 1}. ${tr(n)}`))
    : [TABS.map(tab), upd && !off ? h("a.updmenu", { href: "/update", "data-nav": "" }, icon("down", ""), tr`${upd} is available`) : null];
  const panel = navMenu({ on: T.on, setup: T.setup != null, pages, app: appTalks(S), open: S.menuOpen, close: () => closeMenu(false),
    clock: st ? h("span", clockWords().map((x) => { if (x.removeAttribute) x.removeAttribute("id"); return x; })) : null,
    // the release, where the bar shows the mark alone (rc.10)
    release: releaseShown(S) ? releaseShown(S).one : null });
  const menuBtn = h("button.iconbtn.menubtn", { type: "button", "aria-label": tr("Menu"), "aria-controls": "topmenu", "aria-expanded": S.menuOpen ? "true" : "false", onclick: (ev) => {
    S.menuOpen = !S.menuOpen;
    panel.classList.toggle("open", S.menuOpen);
    ev.currentTarget.setAttribute("aria-expanded", S.menuOpen ? "true" : "false");
  } }, icon("menu", ""));
  const fitCls = S.barFit || "";
  const picker = languagePicker(h, s, (choice) => applyLanguage(choice, true));
  return h("header", { class: `topbar${T.setup != null ? " insetup" : ""}${fitCls ? ` ${fitCls}` : ""}` }, h("div.wrap", brand(), sw, h("div.topmid", mid), h("div.topend", clock, pill, machinePill(O, "", st ? status : null), picker, h("div.menuwrap", menuBtn, panel))));
}
// A newer release, quietly (blue: you, act when it suits you): a dot on
// Settings, which names it to a screen reader and on hover.
function updDot(v) {
  // No brackets in the phone's menu.
  return h("span.updot", { title: tr`${v} is available` }, h("span.vh", " · ", tr`${v} is available`));
}
// The notice itself, to Update, in the bar's middle where the tabs give
// way to the menu; beside six tabs, and on a phone, the dot alone
// (app.css).
function updateNotice(v) {
  return h("a.updnote", { href: "/update", "data-nav": "" }, icon("down", ""), h("span", tr`${v} is available`));
}
// Escape, a press outside ≡ and its list, or the focus leaving them closes
// the list; Escape from inside it puts the focus back on ≡.
function closeMenu(focus) {
  if (!S.menuOpen) return;
  S.menuOpen = false;
  const p = document.getElementById("topmenu");
  if (p) p.classList.remove("open");
  const b = document.querySelector(".menubtn");
  if (b) { b.setAttribute("aria-expanded", "false"); if (focus) b.focus(); }
}
const inMenu = (el) => !!(el && el.closest && el.closest(".menuwrap"));
// 0.31.7: the account switch's list opens and closes as ≡'s does; a pick
// draws the page again as that account sees it.
function toggleAcct(ev) {
  S.acctOpen = !S.acctOpen;
  const m = document.getElementById("acctmenu");
  if (m) m.classList.toggle("open", S.acctOpen);
  ev.currentTarget.setAttribute("aria-expanded", S.acctOpen ? "true" : "false");
}
function closeAcct(focus) {
  if (!S.acctOpen) return;
  S.acctOpen = false;
  const m = document.getElementById("acctmenu");
  if (m) m.classList.remove("open");
  const b = document.querySelector(".acctsw");
  if (b) { b.setAttribute("aria-expanded", "false"); if (focus) b.focus(); }
}
function chooseAcct(address) {
  pick(address);
  S.acctOpen = false;
  render(true);
  const b = document.querySelector(".acctsw");
  if (b) b.focus();
}
const inAcct = (el) => !!(el && el.closest && el.closest(".acctwrap"));
document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeMenu(inMenu(document.activeElement)); });
document.addEventListener("pointerdown", (ev) => { if (!inMenu(ev.target)) closeMenu(false); });
document.addEventListener("focusin", (ev) => { if (!inMenu(ev.target)) closeMenu(false); });
document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeAcct(inAcct(document.activeElement)); });
document.addEventListener("pointerdown", (ev) => { if (!inAcct(ev.target)) closeAcct(false); });
document.addEventListener("focusin", (ev) => { if (!inAcct(ev.target)) closeAcct(false); });

// What the top bar has room for, measured in the bar itself, so the
// labels' real width decides at any window size, zoom or text size, and in
// any language a browser translates the page into (9 Nov: at
// 1,680 px the app's window showed no tabs, by a fixed 1,180 px). The bar
// tries each in turn, all before the next paint, each step keeping the
// ones before it: everything; without the time, which heads ≡'s list
// instead; this computer's name as its glyph alone (the name its tooltip);
// the release lines in ≡'s list; the mark without "6529 Validator" (its
// name to a screen reader); the state as its glyph alone (its words its
// tooltip, and its name to a screen reader); and only then without the
// tabs, ≡'s list starting with the pages, where "6529 Validator" and the
// state's words come back while they fit and then go again in that order
// (10 Nov: at 1,000 px the tabs went with 475 px of the bar
// empty; the state went to a bare glyph beside the whole wordmark; this
// computer's name went and came back twice between 910 and 765 px; at
// 760 px the wordmark had room but stayed away). Nothing else comes back
// as the bar narrows. With the
// tabs, they fit when they show (a phone's bar has none, app.css) and the
// bar's right end stays inside its edge; without them, the right end
// alone. It
// measures every tab as wide as the current one's bolder label (.measure),
// so the bar decides the same on every page, whichever tab is current.
// The app's own screens, which have no current tab, measure their bar,
// the same bar, the same way (crates/app pages.rs BAR_JS).
const FITS = ["", "noclock", "noclock noname", "noclock noname norel", "noclock noname norel nobrand", "noclock noname norel nobrand noword", "fold noclock noname norel", "fold noclock noname norel nobrand", "fold noclock noname norel nobrand noword"];
const FIT_CLASSES = ["noclock", "noname", "norel", "nobrand", "noword", "fold"];
function fitBar() {
  const bar = root.querySelector("header.topbar");
  const wrap = bar && bar.firstElementChild;
  const end = wrap && wrap.querySelector(".topend");
  if (!end || typeof end.getBoundingClientRect !== "function" || typeof getComputedStyle !== "function") return;
  const mid = wrap.querySelector(".topmid .nav, .topmid .stepper");
  const rtl = language().labels.dir === "rtl";
  const edge = () => wrap.getBoundingClientRect().right - (parseFloat(getComputedStyle(wrap).paddingRight) || 0);
  const inside = () => rtl
    ? end.getBoundingClientRect().left >= wrap.getBoundingClientRect().left + (parseFloat(getComputedStyle(wrap).paddingLeft) || 0) - 0.5
    : end.getBoundingClientRect().right <= edge() + 0.5;
  const fits = (f) => (f.startsWith("fold") || (!!mid && mid.getClientRects().length > 0)) && inside();
  const set = (f) => { const on = f.split(" "); for (const x of FIT_CLASSES) bar.classList.toggle(x, on.includes(x)); };
  let fit = FITS[FITS.length - 1];
  bar.classList.add("measure");
  for (const f of FITS) {
    set(f);
    if (f === fit || fits(f)) { fit = f; break; }
  }
  bar.classList.remove("measure");
  set(fit);
  S.barFit = fit;
}
// Again on the next frame after a resize, a font that loads, or a label
// whose words change in place (a browser's translation).
let fitFrame = 0;
const fitSoon = () => { if (!fitFrame) fitFrame = requestAnimationFrame(() => { fitFrame = 0; fitBar(); }); };
window.addEventListener("resize", fitSoon);
if (document.fonts && document.fonts.addEventListener) document.fonts.addEventListener("loadingdone", fitSoon);
const relabeled = typeof MutationObserver === "function" ? new MutationObserver(fitSoon) : null;
// The bar's state for the app's own screens, which draw the same bar
// (crates/app pages.rs header): the state pill, this computer, whether the
// time is this computer's, and the holder's Light or Dark. Told when it
// changes, in the app's window only.
let toldBar = "";
function tellBar() {
  if (!appTalks(S) || !S.barState) return;
  const t = store("validator.theme");
  const said = JSON.stringify({ ...S.barState, local: localTimeShown(), theme: t === "light" || t === "dark" ? t : null });
  if (said === toldBar) return;
  toldBar = said;
  tellApp(`bar\n${said}`);
}
function watchBar() {
  fitBar();
  if (!relabeled) return;
  relabeled.disconnect();
  for (const x of root.querySelectorAll("header.topbar .brand, header.topbar .topmid")) relabeled.observe(x, { childList: true, characterData: true, subtree: true });
}

// The certificate a tab opens: today's or the last one held; before the
// network's first day, that day's (release night's tab
// named Sat 31 Oct, the day before the network).
function certDefault(d, day) {
  if (d && d.rec && d.rec.certificate) return d.rec.day;
  if (d && d.prevRec) return d.prevRec.day;
  const d1 = S.status ? networkFirstDay(S) : null;
  return d1 != null && day != null && day < d1 ? d1 : day;
}

// A test network, on every screen, setup included: one
// striped line; on a phone, its short form.
function testBanner() {
  if (!S.session || !isTest(S)) return null;
  const name = testName(S);
  return h("div.banner.test", { role: "note" }, h("div.wrap", icon("info", "g"),
    h("span.long", h("b", tr`Test network “${name}”.`), tr(" Nothing this validator signs counts on the real network, and a wallet authorization made here doesn't work there.")),
    h("span.short", h("b", tr`Test network “${name}”`), " · nothing here counts")));
}

// The pill everywhere but Today follows Today's state: it says how the
// node is, whichever page shows it (Waiting on Network, All
// good on Today, minutes apart).
function homeTop(d) {
  if (!S.status) return null;
  try { return today(S, A).top; } catch (_) { return null; }
}
// 0.31.7, the family pack: the state of every account here in one pill, as
// each one's Today says it: the one that needs the holder, else the one
// getting ready or waiting, else All good. null with one account.
const PILL_RANK = { need: 3, busy: 2, calm: 1, ok: 0 };
// The pages about one account (route's viewOf), Today aside: with All
// accounts chosen, each says which account it shows (family.js allNote).
const ACCOUNT_PAGE = /^\/(keys(\/(replace|stop|add|move|how))?|history|alerts|certificate(\/\d+)?|card\/\d+|leave|grant)$/;
function familyTop() {
  const tops = familyTops(S, A);
  if (!tops || !tops.length) return null;
  const rank = (t) => PILL_RANK[(PILL[t.status || "ok"] || PILL.ok)[0]] || 0;
  const worst = tops.reduce((w, t) => (rank(t) > rank(w) ? t : w));
  return rank(worst) > 0 ? worst : { status: "ok", pillWord: null };
}

// After a restart the sign-in is gone: one strip that says so and how to
// get it back, in the system's words. On a page that can only look, the same strip from the start, with the
// system's own words (a footer line was the only sign, and
// the controls looked usable until pressed).
function sessionStrip() {
  if (!S.session || S.session.mode !== "node") return null;
  // A page left open across an update that didn't reload by itself
  // (rc.20): one line, and the button; also on a page that can't read
  // the status.
  if (S.stale && !S.reloading) {
    const [b, rest] = staleWords(!!S.sessionLost);
    return h("div.flash.stale", { role: "status" }, h("div.wrap", icon("info", "g"), h("span", h("b", b), rest), btn(tr("Reload"), { cls: "btn-sm btn-ghost", on: () => reloadTo(S.stale, !!S.sessionLost || !!S.session.admin, false) })));
  }
  if (!S.status) return null;
  // "is it broken?", and "only show things" unclear.
  if (S.sessionLost) {
    const [b, rest] = signedOutWords(machine(S), !!S.updated);
    return h("div.flash", { role: "status" }, h("div.wrap", icon("info", "g"), h("span", h("b", b), rest)));
  }
  if (S.session.admin) return null;
  // Why it can only show things, and the way back (
  // readers asked what they had done differently).
  const O = machine(S);
  const app = !((O.rack && O.os !== "win") || O.os === "pi" || (O.os === "linux" && O.tray == null));
  // "did someone else open my page?", and "what
  // one-time link?".
  // "what app, if this page is the app?": the app by
  // its name.
  return h("div.flash.ro", { role: "status" }, h("div.wrap", icon("eye", "g"), h("span", h("b", tr("Read-only preview. ")), tr`This page wasn't opened ${app ? tr("from 6529 Validator") : tr("with the validator's one-time link")}. To change settings, ${reopenWords(O)}`)));
}

// The phone's tab bar (14 Nov 2026; lib.js phoneTabs): Today,
// Chain, Account, Network and More, with Settings' update dot.
function tabbar(on) {
  const upd = S.status && updateAvailable(S) && S.path !== "/update" ? S.status.update.latest : null;
  if (S.morePath !== S.path) { S.moreOpen = false; S.morePath = S.path; }
  return phoneTabs({ tabs: TABS, here: onTab(on), open: !!S.moreOpen, dot: upd ? () => updDot(upd) : null, toggled: (now) => { S.moreOpen = now; } });
}
// Escape or a press outside closes More's list.
// As ≡'s list (closeMenu): Escape, a press outside, or the focus leaving
// it closes More's list; Escape from inside puts the focus back on More.
function closeMore(focus) {
  if (!S.moreOpen) return;
  S.moreOpen = false;
  const p = document.getElementById("tabsheet");
  if (p) p.classList.remove("open");
  const b = document.querySelector(".tabmore");
  if (b) { b.setAttribute("aria-expanded", "false"); if (focus) b.focus(); }
}
const inMore = (el) => !!(el && el.closest && el.closest(".tabmorewrap"));
document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeMore(inMore(document.activeElement)); });
document.addEventListener("pointerdown", (ev) => { if (!inMore(ev.target)) closeMore(false); });
document.addEventListener("focusin", (ev) => { if (!inMore(ev.target)) closeMore(false); });

// P53 §15.4: every first screen says that 6529 never starts a DM or asks
// for a seed phrase, and links the plain-words page. The guide's form, as the
// installers and the CLI say it (B16: testers DM their logs to 6529).
const ANTI_SCAM = "6529 never starts a DM with you or asks for a seed phrase";
// Help covers the daily TDH and the chain (rc.18), so it is named Help.
const plainWords = () => h("a", { href: "/help", "data-nav": "" }, tr("Help"));

// In the app's window only, first in the footer on every page (rc.10;
// the footer counts in no screen's word budget).
const bgLine = () => appTalks(S) ? h("span.bgline", backgroundWords(machine(S))) : null;
// Its Log view and its report, last in the footer on every page of its
// window, as ≡'s list has them (9 Nov: rc.9 had left them in a menu
// only). A browser can show neither.
const appLinks = () => appTalks(S) ? h("span.applinks", ACTIONS.filter((a) => a.key === "log" || a.key === "report").map((a, i) => [i ? h("span", { "aria-hidden": "true" }, " · ") : null,
  h("button.linkbtn", { type: "button", onclick: () => tellApp(a.app) }, tr(a.label))])) : null;

function footer(f) {
  if (f === false) return null;
  if (f && f.minimal) {
    return h("footer.foot", h("div.wrap", h("span", icon("lock", "g"), `${tr(ANTI_SCAM)}.`)));
  }
  if (f && f.setup) {
    // No lost-computer link while setting up: a first-time holder has none. Keys and Help keep it.
    // The link on the grid's right edge, as on Today.
    // Where the one signature is (said on the key step,
    // where nothing asks the wallet).
    // The CLI's sign page (grant.js, foot.grant) asks for that message
    // itself, so it says so.
    // Welcome names the version and its network here, not over its
    // headline (lean, docs/ui-words.md: setup.js
    // testVersion).
    // The top bar already names the release under 6529 Validator
    // (14 Nov: a version said twice), so the footer names only a test
    // network.
    return h("footer.foot", h("div.wrap", bgLine(), f.welcome && S.status && isTest(S) ? h("span", testVersion(runningVersion(S), S)) : null, h("span", icon("lock", "g"), `${tr(ANTI_SCAM)}. ${f.grant ? tr("This page asks your wallet to sign one message.") : tr("In setup, your wallet signs one message, on the Authorize step.")}`),
      h("span.push", plainWords()), appLinks()));
  }
  const st = S.status;
  // The network by name ("network 6529-validator-1").
  return h("footer.foot", h("div.wrap", bgLine(),
    // No internal word ("(main)"), and never a
    // count ("6529 validators" read as 6,529 of them).
    st ? h("span", isTest(S) ? tr`Network: test network “${testName(S)}”` : tr("Main network")) : null,
    // The app's release, in its window, when the service runs another
    // (rc.10); the version alone is the top bar's (14 Nov: said
    // twice on every page).
    st && releaseShown(S) && releaseShown(S).differs ? h("span", releaseShown(S).one) : null,
    // No independence claim: nothing on this machine can check it, and the
    // release's only built-in peers are 6529's (D149).
    h("span", icon("lock", "g"), tr(ANTI_SCAM)),
    plainWords(), appLinks()));
}

// P53 §15.2 step 3: Tor switched off on a home machine is a clear warning
// on every screen, not a caption. A data-center machine runs without Tor by
// default and gets the plain fact where its connection is shown, no alarm.
function torBanner() {
  const st = S.status;
  if (!st || S.session.mode !== "node" || st.mode === "rack" || st.tor.enabled) return null;
  const su = S.setup;
  const can = !!su && (su.configurable || []).includes("tor_enabled") && S.session.admin;
  const on = can ? btn("Turn Tor back on", { cls: "btn-sm btn-primary", on: () => A.control({ command: "configure", tor_enabled: true }, null) })
    : h("a.btn.btn-sm.btn-ghost", { href: "/settings", "data-nav": "" }, tr("Settings"));
  return h("div.banner.need", { role: "alert", id: "tor-off" }, h("div.wrap", icon("alert", "g"),
    // "where you live" overstates what an address shows.
    h("span.long", h("b", tr`Tor is off on ${machine(S).this}. `), tr("Other validators and the servers it reads from see its internet address, which shows roughly where it is.")),
    h("span.short", h("b", tr("Tor is off.")), tr(" Others see this computer's address.")),
    h("div.act", on)));
}

// ---------------------------------------------------------------- routing
function route(d) {
  const p = S.path;
  const st = S.status;
  // 0.31.7, the family pack: the pages about one account read the status as
  // the account the switch picks sees it (family.js viewOf); the pages
  // about the whole computer read it as it is. With one account, S.
  const V = viewOf(S);
  let m;
  if (S.session.mode === "sign_page" || p === "/grant") return grantPage(V, A);
  if (p === "/setup/welcome") return welcome(S, A);
  if (p === "/setup/key") return lockKey(S, A);
  if (p === "/setup/authorize") return authorize(S, A) || lockKey(S, A);
  if (p === "/setup/done") return st && st.keys.length && firstSigned(S) != null ? today(V, A) : peak(S, A);
  if ((m = /^\/certificate(?:\/(\d+))?$/.exec(p))) {
    const day = m[1] ? +m[1] : certDefault(d, st.today);
    return certificate(V, A, day, frameParam());
  }
  if ((m = /^\/card\/(\d+)$/.exec(p))) return card(V, A, +m[1]);
  if (p === "/network") return network(S, A);
  if (isChainPath(p)) return chainPage(S, A);
  if (isExplorerPath(p)) return explorerPage(S, A);
  // Account: the holder's money, today's Awards page under the menu's
  // name, its balance under it (account.js); /awards, its old address,
  // still opens it.
  if (p === "/account" || p === "/awards") return accountPage(S, A);
  // every transaction the page can make, each opening its screen (29 Nov)
  if (p === "/transactions") return transactionsPage(S, A);
  if (isNetPage(p)) return netAwardsPage(S, A);
  if (isSignPath(p)) return signPage(S, A);
  if (isRulesPath(p)) return rulesPage(S, A);
  // An identity's apps and devices (devices.js) has no screen yet: its
  // address shows "not found" until it does, not the identity page that
  // isIdentityPath would draw for any /identity/ path.
  if (p === DEVICES_PATH) return notFound("home");
  // the identity and its wallets on one page (idpage.js), before
  // Identity's and the wallet's own screens under it
  if (isIdPagePath(p)) return idPage(S, A);
  if (isIdentityPath(p)) return identityPage(S, A);
  // 6529 AI's providers: their screens and a change's own page (providers.js)
  if (isProviderPath(p)) return providersPage(S, A);
  // 6529 AI's model list: its screens and a change's own page (models.js)
  if (isModelPath(p)) return modelsPage(S, A);
  if (isEscrowPath(p)) return escrowPage(S, A);
  if (isHeldPath(p)) return claimPage(S, A);
  if (isSponsorPath(p)) return sponsorPage(S, A);
  if (isBatchPath(p)) return batchPage(S, A);
  // created assets (rule version 12): an asset's page and its screens
  if (isAssetPath(p)) return assetPage(S, A);
  // the 6529 NFT (rule version 12): works, collections and their screens
  if (isNftPath(p)) return nftPage(S, A);
  if (isWalletPath(p)) return walletPage(S, A);
  if (isMarketPath(p)) return marketPage(S, A);
  // the waves' results that are ready to settle (rule version 7)
  if (isWavesPath(p)) return settlePage(S, A);
  // Send (transactions.js SEND_PATH); its address before 0.31.2, and a sent
  // transfer's own page, open it too for one release cycle
  if (p === SEND_PATH || p === "/awards/send") return sendPage(S, A, null);
  // this computer's own transactions, and what waits for it (Transactions)
  if (p === HISTORY_PATH) return yourTransactionsPage(S, A);
  if (p === WAITING_PATH) return waitingPage(S, A);
  if (p === CANCEL_PATH) return cancelPage(S, A);
  if ((m = /^\/awards\/send\/(0x[0-9a-fA-F]{1,64})$/.exec(p))) return sendPage(S, A, m[1]);
  if (p === "/keys") return keys(V, A, "");
  if (p === "/keys/chain") return chainAuthPage(S, A);
  if (p === "/keys/replace") return keys(V, A, "replace");
  if (p === "/keys/stop") return keys(V, A, "stop");
  if (p === "/keys/add") return keys(V, A, "add");
  if (p === "/keys/move") return keys(V, A, "move");
  if (p === "/keys/how") return keysHow(V, A);
  // 0.31.7, the family pack: another account on this computer (the whole
  // computer's page: its wallet picks the account), and one leaving it:
  // the account its address names, never the one the switch or another
  // tab picks; one not on this computer, Keys.
  if (p === "/keys/add-account") return addAccount();
  if ((m = /^\/keys\/remove-account\/(0x[0-9a-fA-F]{40})$/.exec(p))) return removePage(S, A, m[1]) || keys(V, A, "");
  if (p === "/history" || p === "/alerts") return historyPage(V, A);
  if (p === "/settings") return settings(S, A, "");
  if (p === "/settings/access") return settings(S, A, "access");
  if (p === "/update") return update(S, A);
  if (p === "/releases") return releasesPage(S);
  if (p === "/leave") return leave(V, A, "");
  if (p === "/leave/uninstall") return leave(S, A, "uninstall");
  if (p === "/help") return help(S, A);
  if ((m = /^\/help\/([a-z]+)$/.exec(p)) && isTopic(m[1])) return topic(S, A, m[1]);
  if (p === "/this") return thisMachine(S, A);
  // A page that doesn't exist: the top bar and a way back (the server's bare "no such page").
  if (/^\/help\//.test(p)) return notFound("help");
  if (p !== "/" && p !== "/setup/done" && p !== "/setup") return notFound("home");
  // Today, or the moment once: the first final certificate with you in it,
  // whichever day the page is first opened after it.
  // 0.31.7: All accounts, their day on one page.
  if (picked(S) === ALL) return allToday(S, A);
  const md = momentDay(V);
  if (md != null) return firstCertificate(V, A, md);
  return today(V, A);
}

// Keys › Add another account (family.js; grant.js's "another" plan): its
// own wallet flow, begun on each visit; at five accounts, Keys says why not.
function addAccount() {
  if (accountViews(S).length >= MAX_ACCOUNTS && !(S.gf && S.gf.phase === "done")) return keys(viewOf(S), A, "");
  if (!S.grantPlan || S.grantPlan.variant !== "another") {
    S.grantPlan = { variant: "another", keys: [], keep_current: true, name: "" };
    resetFlow(S);
  }
  return grantPage(S, A);
}

// The page for an address the validator doesn't know.
function notFound(where) {
  const help = where === "help";
  const main = h("main#main", { tabindex: "-1" }, h("div.wrap", h("section.setup", h("div",
    h("span.label", help ? tr("Help") : tr("Not found")),
    h("h1.display.mt14", tr("This page doesn't exist.")),
    h("p.lede", help ? tr("Help has no page by that name.") : tr("The validator has no page at this address.")),
    h("div.btns", help ? btn(tr("Go to Help"), { href: "/help", arrow: true }) : [btn(tr("Go to Today"), { href: "/", arrow: true }), btn(tr("Help"), { href: "/help", cls: "btn-quiet" })])))));
  return { top: { on: help ? "help" : "" }, main, title: tr("Not found") };
}

// The day details' part of the redraw key: their records' certificates and
// the signatures in their accounts, so the ring's card follows them.
function detailsKey(S) {
  return Object.entries(S.details || {}).map(([d, v]) => [d, v && v.record && v.record.certificate ? v.record.certificate.signed_weight : null,
    v && v.accounts ? v.accounts.map((a) => (a.signed || []).map((r) => `${r.weight}:${r.keys}`).join(",")).join(";") : null]);
}
// A detail older than its record's certificate: the ring's card would not
// match it, so it is asked for again at once.
function detailStale(S, rec) {
  const det = S.details && S.details[rec.day];
  const a = rec.certificate, b = det && det.record && det.record.certificate;
  return !!(a && b && (a.signed_weight !== b.signed_weight || a.cycle_root !== b.cycle_root));
}
let lastKey = "";
let lastPath = null;
let anim = null;

function volatile(k, v) {
  return k === "now_unix" || k === "anchor_age_secs" || k === "updated_unix" || k === "raised_unix" || k === "written_unix_ms" ? undefined : v;
}

function render(force) {
  if (!S.session) return;
  if (anim && !force) return;
  const fresh = lastPath !== S.path;
  let view;
  if (!S.session.reads) {
    // The grant page's own way in (a second browser was told
    // to run validator open --print, the wrong command for this page).
    const sign = S.session.mode === "sign_page";
    view = { top: { plain: true }, main: h("main#main", h("div.wrap", h("div.sheetwrap", h("div.sheet", h("span.label", "6529 Validator"), h("h1.h1", sign ? tr("Open the link the grant page printed.") : tr("Open the link the validator printed.")), h("p.lede.lede-s", loginWords() || (sign ? tr`Each link works once. For a new one, run ${"validator grant sign-page"} again on this computer.` : tr`This page answers on your private network only for a browser that opened the one-time link. On the validator, run ${"validator open --print"} for one.`)))))), foot: { minimal: true } };
  } else if (S.session.mode === "node" && !S.status) {
    view = { top: { plain: true }, main: h("main#main", h("p.loading", S.lost ? tr("The validator service isn't answering. Check that it is running.") : tr("Reading this validator's state…"))), foot: false };
  } else {
    const st = S.status;
    if (st && (st.setup_pending || []).includes("KEY") && (S.path === "/" || S.path === "/setup/authorize") && S.session.mode === "node") {
      history.replaceState(null, "", "/setup/welcome");
      S.path = "/setup/welcome";
    }
    if (st && st.data.history === "NONE" && !store("validator.netfirst") && S.netfirstSession === undefined) {
      const finals = ((S.network && S.network.recent) || []).filter(isFinal);
      if (finals.length === 1 && st.data.history_progress_permille == null) { S.netfirstSession = true; store("validator.netfirst", "1"); }
    }
    // UTC, or this computer's time where the install's settings say so
    // (B134); a switch just pressed in Settings counts until the settings
    // say the same.
    if (S.localTimePending != null && localTimeOf(S.setup) === S.localTimePending) S.localTimePending = null;
    const local = S.localTimePending != null ? S.localTimePending : localTimeOf(S.setup);
    setLocalTime(local);
    // 0.31.7: the day of the account the page shows (family.js viewOf; S
    // itself with one account).
    let d = null;
    try {
      d = st ? derive(viewOf(S)) : null;
      // Start-up progress and the build too, so a new step, event or mixed
      // install shows without waiting for a status change; while it starts,
      // the minute too, so "Trying ...: 4 min" moves (LB13).
      const minute = S.progress ? Math.floor(Date.now() / 60000) : null;
      // Chain follows the chain as it moves (rc.18)
      const chainNow = isChainPath(S.path) || isExplorerPath(S.path) ? { c: S.chain, a: S.awards, v: S.chainAuth, b: S.chainSeq, q: S.search } : null;
      // The estimate, daily awards and transfers refresh at different intervals.
      const balanceRead = S.path === "/account" || S.path === "/awards"
        ? [S.chain && S.chain.state, S.awards, S.chainAuth, S.awardsDays, S.transfers] : null;
      // Refresh Today when the chain applies the day or the certificate's read time changes.
      const todayRead = st && S.path === "/" && S.chainDays && S.chainDays.active ? [S.chainDays, S.chainDaysStale, Math.floor(st.now_unix / 60)] : null;
      // Repaint event times with the clock after a zone change, even if the node's answer is unchanged.
      const displayZone = local && currentTimeZone();
      const key = JSON.stringify([S.path, picked(S), st, todayRead, balanceRead, S.network, S.keys, S.alerts, S.cycles.length, detailsKey(S), S.torSpeed && { ...S.torSpeed, eta_secs: undefined }, S.setup, S.gf && S.gf.phase, S.flashMsg, S.lost, S.session, local, displayZone, S.progress, S.build, S.releasesKey, S.netSeq, chainNow, minute], volatile);
      if (!force && !fresh && key === lastKey) return tick();
      lastKey = key;
      view = route(d);
    } catch (e) {
      view = brokenView(e);
    }
    view.derived = d;
    // 0.31.7: with All accounts chosen, every page about one account says
    // which one it shows (Today shows them all).
    // With All identities chosen the wallet pages show the first
    // identity's wallets, and say so (allNote), as Keys and History do.
    const note = !st ? null : ACCOUNT_PAGE.test(S.path) || isWalletPath(S.path) ? allNote(viewOf(S)) : onChainIdentity(S.path) ? chainNote(S, myWallet(S)) : null;
    if (note) view.banner = view.banner ? h("div", view.banner, note) : note;
  }
  draw(view, fresh);
  if (lastPath !== S.path) { S.ring = null; S.torSpeedWhy = null; S.torFocus = null; }
  lastPath = S.path;
}

// A screen whose view throws (B154: rc.8's Settings did, and the click
// seemed to do nothing). The bar stays, so every other screen can still be
// reached; the error is said on the page and, in the app's window, in the
// app's log (crates/app main.rs may_say), once per screen and error.
let lastBroken = "";
function brokenView(e) {
  const why = String((e && e.name ? `${e.name}: ${e.message}` : e) || "an error").slice(0, 200);
  if (`${S.path} ${why}` !== lastBroken) {
    lastBroken = `${S.path} ${why}`;
    if (typeof console !== "undefined") console.error(e);
    if (appTalks(S)) tellApp(`page-error\n${S.path} ${why}`);
  }
  return { top: {}, main: h("main#main", h("div.wrap", h("p.loading", tr`This screen couldn't be shown (${why}). The other screens still work.`))) };
}

function draw(view, fresh) {
  // a new page ends any motion still running on the old one
  if (anim) anim.cancel();
  // Keep the focused control, and a field's caret, across a redraw (UI-01:
  // a switch with no id lost the focus to the page on every changed answer).
  const keep = focusMark(document.activeElement, root);
  // The same page drawn again with the node's next answer: every fold as
  // the holder left it, the words they were typing and the scroll (B142:
  // "The detail" closed a few seconds after it was opened). A new page
  // keeps only the folds with a key, as before.
  const held = fresh ? null : holdState(root);
  const scrollY = window.scrollY || 0;
  const open = new Set([...root.querySelectorAll("details[data-key][open], details.receipt[open]")].map((x) => x.dataset.key || "receipt"));
  const d = view.derived || null;
  const parts = [h("a.skip", { href: "#main" }, tr("Skip to the page")), topbar(view.top || {}, d)];
  // What to do, in this system's words (the
  // strip frightened without saying).
  // Neutral: a sleeping computer isn't an emergency.
  if (S.lost && S.status) parts.push(h("div.flash.lost", { role: "status" }, h("div.wrap", icon("info", "g"), h("span", h("b", tr("The validator service isn't answering.")), tr` This page shows what it said last and keeps trying. ${startWords(machine(S))} While it's off, your identity keeps counting as long as any of its keys signed in the last 7 days.`))));
  // The test strip first, then what just happened (the
  // confirmation was wedged between the bar and the strip).
  parts.push(languageWarning(h, (choice) => applyLanguage(choice, true)));
  parts.push(testBanner());
  if (S.flashMsg) parts.push(h("div", { class: `flash${S.flashMsg[0] ? " bad" : ""}`, role: "status" }, h("div.wrap", icon(S.flashMsg[0] ? "alert" : "checkc", S.flashMsg[0] ? "g bad" : "g ok"), h("span", S.flashMsg[1]))));
  // A celebration keeps its first screen: a page that can only look says
  // so under it ("You're in the record." under a warning).
  const strip = sessionStrip();
  if (!view.stripAfter) parts.push(strip);
  // An urgent update or an unsafe release: red, on every page but Update.
  if (S.status && S.session.mode === "node" && S.path !== "/update") {
    parts.push(updateBanner(S, { noStep: !!(view.top && view.top.updateInSlot) }), imageWarning(S));
  }
  // A mixed install: red, on every page (rc.8).
  if (S.status && S.session.mode === "node") parts.push(mixedBanner(S));
  if (view.banner) parts.push(view.banner);
  parts.push(torBanner());
  if (!fresh && view.main) view.main.classList.remove("anim");
  // Back on every page that isn't a top tab (B146: the app's window has no
  // browser bar), first in the content; it takes the place of the phone's
  // "Today" link.
  const back = view.main && S.session && S.session.reads ? backFor(d) : null;
  if (back) {
    const w = view.main.querySelector(".wrap") || view.main.querySelector(".sheet") || view.main;
    for (const x of view.main.querySelectorAll("a.backlink")) x.remove();
    w.prepend(back);
  }
  // The phone's tab bar in a browser; the app's window has one list, ≡'s
  // (9 Nov 2026).
  const tabs = view.tab !== undefined && !appTalks(S);
  parts.push(view.main, view.stripAfter ? strip : null, footer(view.foot), tabs ? tabbar(view.tab) : null);
  clear(root);
  for (const p of parts) if (p) root.appendChild(p);
  document.body.classList.toggle("has-tabbar", tabs);
  watchBar();
  tellBar();
  for (const x of root.querySelectorAll("details.receipt")) if (open.has("receipt")) x.open = true;
  for (const x of root.querySelectorAll("details[data-key]")) if (open.has(x.dataset.key)) x.open = true;
  if (held) held.restore(root);
  markDrawn(root);
  if (held && Math.abs((window.scrollY || 0) - scrollY) > 1) window.scrollTo(0, scrollY);
  // Settings' tabs on a phone: the open one in view (
  // Access was off-screen on /settings/access).
  const sn = root.querySelector(".setnav");
  const son = sn && sn.querySelector("a.on");
  if (son && sn.scrollWidth > sn.clientWidth) {
    const dx = son.getBoundingClientRect().left - sn.getBoundingClientRect().left;
    sn.scrollLeft = Math.max(0, sn.scrollLeft + dx - 16);
  }
  document.title = tr`${view.title || "Today"} · 6529 Validator`;
  // Commands drawn with this system's prompt: none on Windows, where they
  // are PowerShell's (B52).
  if (S.setup && S.setup.os) html.setAttribute("data-os", S.setup.os);
  html.classList.toggle("still", store("validator.motion") === "off");
  // The same page: the same control again, or, when it is gone, the page's
  // main part, so the next Tab starts there and not at the top bar. A new
  // page: its heading (or the control it names), so a keyboard or screen
  // reader starts on what changed; a field with an id keeps its focus.
  let kept = false;
  if (keep && (!fresh || keep.id)) kept = focusAgain(root, keep);
  if (keep && !kept && !fresh) focusMain(false);
  if (fresh) {
    window.scrollTo(0, 0);
    const f = view.focus && !kept ? document.getElementById(view.focus) : null;
    if (f) f.focus({ preventScroll: true });
    else if (!kept && lastPath !== null) focusMain(true);
    if (view.motion) runMotion(view);
  }
  if (S.wantHash) followHash();
}

// The page's heading (a new page) or its main part, focusable from script
// only (tabindex -1), without a scroll.
function focusMain(heading) {
  const m = root.querySelector("main");
  const el = (heading && m && m.querySelector("h1")) || m;
  if (!el) return;
  if (!el.hasAttribute("tabindex")) el.setAttribute("tabindex", "-1");
  el.focus({ preventScroll: true });
}

// "Add a peer" from Today lands on Settings › Peers with its form open
// (it opened Settings at the top).
// #add-peer (peers.js's link) does the same: the form
// it names exists only once open, so a second visit opens it from here.
function followHash() {
  const id = S.wantHash;
  const peer = id === "peers" || id === "add-peer";
  const el = document.getElementById(peer ? "peers" : id);
  if (!el) return;
  if (!S.hashScrolled) { el.scrollIntoView({ block: "start" }); S.hashScrolled = true; }
  if (id === "needs-you") el.focus({ preventScroll: true });
  const open = peer && document.getElementById("add-peer");
  const b = peer && !open ? el.querySelector("#open-add-peer") : null;
  // The list may still be loading: its button comes with a later draw.
  if (peer && !open && !b) return;
  S.wantHash = null;
  S.hashScrolled = false;
  if (b) b.click();
}

// ---------------------------------------------------------------- motion (UI-SPEC §2.5): any key or click skips
function runMotion(view) {
  if (reducedMotion()) return;
  const dur = view.motion === "peak" ? 2400 : 1400;
  const start = performance.now();
  const detach = () => { window.removeEventListener("keydown", stop, true); window.removeEventListener("pointerdown", stop, true); };
  const cancel = () => { if (anim) cancelAnimationFrame(anim.raf); anim = null; detach(); };
  // the frames draw the ring alone; at the end the page is drawn again,
  // so the certificate's ring has its card, its keys and its id
  const done = () => { if (view.frame) render(true); };
  function stop() { if (anim) { cancel(); frame(1); done(); } }
  const frame = (t) => {
    if (view.motion === "peak") {
      const box = document.getElementById("peakfig");
      const txt = document.getElementById("peaktext");
      if (!box) return;
      const old = box.querySelector("svg.shield");
      if (old) old.replaceWith(peakFigure(S, t));
      if (txt) {
        txt.className = "ptext" + (t < 1 ? " o" + Math.max(0, Math.min(10, Math.round((0.15 + 0.85 * Math.max(0, Math.min(1, (t - 0.7) / 0.25))) * 10))) : "");
      }
    } else if (view.frame) {
      const f = view.frame(t);
      const old = root.querySelector(".certfig svg.shield");
      if (old) old.replaceWith(f.fig);
      const v = document.getElementById("verdict");
      if (v) { v.classList.forEach((c) => { if (/^o\d+$/.test(c)) v.classList.remove(c); }); if (t < 1) v.classList.add("o" + Math.round(f.verdict * 10)); }
    }
  };
  anim = { raf: 0, cancel };
  frame(0);
  const loop = (now) => {
    if (!anim) return;
    const t = Math.min(1, (now - start) / dur);
    frame(t);
    if (t < 1) anim.raf = requestAnimationFrame(loop);
    else { cancel(); done(); }
  };
  anim.raf = requestAnimationFrame(loop);
  window.addEventListener("keydown", stop, true);
  window.addEventListener("pointerdown", stop, true);
}

function tick() {
  const el = document.getElementById("clocktime");
  if (!el || !S.status || S.lost) return;
  const now = S.now();
  el.textContent = clockText(now);
  const dt = document.getElementById("clockdate");
  if (dt) dt.textContent = localDate(now);
  const box = el.closest && el.closest(".clock");
  if (box) {
    const local = !utcHere(now);
    if (box.classList.contains("local") !== local) {
      box.classList.toggle("local", local);
      fitSoon();
    }
  }
  // the menu's copy of the time (a phone's bar has no room for it)
  const mc = document.querySelector(".menuclock > span");
  if (mc && dt) mc.replaceChildren(dt.cloneNode(true), el.cloneNode(true));
  if (mc) mc.querySelectorAll("[id]").forEach((x) => x.removeAttribute("id"));
}

// "Last heard 14:05 UTC": the stopped clock while the validator doesn't
// answer, by the page's one rule for times (B134: it was this computer's
// time whatever the setting).
function lastHeard(at) {
  return S.fetchedAt ? tr`Last heard ${clockText(at)}` : tr("Not answering");
}

// The node's restart warning in this system's words (the
// Mac app has no window to quit, and reopening it doesn't restart a
// running validator; Windows has no app to reopen).
function warningWords(w) {
  if (/^Saved to config\.toml\. Restart the validator/.test(String(w || "")) && S.status) return tr`Saved. ${nextStartWords(S, machine(S))} ${restartWords(S, machine(S))}`;
  return w;
}

function loginWords() {
  const p = new URLSearchParams(location.search).get("login");
  // The way back in the system's words, never a terminal first.
  const again = S.setup && S.setup.os ? reopenWords(machine(S)) : tr("open 6529 Validator from Applications (on Windows, from the Start menu).");
  if (p === "refused") return tr`That one-time link was used already or has expired. For a new one, ${again}`;
  // Who sent it, and the way in ("who sent me a bad
  // link?").
  // "is someone trying to get into my page?".
  // "someone tried something. Who?".
  if (p === "elsewhere") return tr`A link from another website opened this page. The page ignores such links, so nothing changed. To use the page, ${again}`;
  return null;
}

// ---------------------------------------------------------------- navigation
// Back (B146, lib.js backParent): none on a top tab, the Certificate tab's
// own day included; else to the page this one was opened from, or the page
// above it when the holder came straight in.
function backFor(d) {
  const parent = backParent(S.path);
  if (!parent || (S.status && S.path === `/certificate/${certDefault(d, S.status.today)}`)) return null;
  return backButton(parent, (to) => { if (history.state && history.state.from) history.back(); else go(to, true); });
}

function go(path, push = true) {
  // Each entry names the page it was opened from, so Back can step back to
  // it (B146).
  if (push) history.pushState({ from: S.path }, "", path);
  S.wantHash = path.includes("#") ? path.slice(path.indexOf("#") + 1) || null : null;
  S.hashScrolled = false;
  if (path !== S.path && !path.startsWith("/grant")) { if (!path.startsWith("/setup/authorize")) resetFlow(S); }
  if (path === "/grant" && !S.grantPlan) resetFlow(S);
  const nextPath = path.split("#")[0].split("?")[0];
  if (nextPath !== S.path) leaveTransaction(S, last);
  S.path = nextPath;
  // Uninstall's choice is for one visit, kept through its wallet step.
  if (S.path !== "/leave/uninstall" && !S.path.startsWith("/grant")) S.uninstallChoice = null;
  const q = path.split("#")[0].split("?")[1];
  S.search = q && keepsQuery(S.path, `?${q}`) ? `?${q}` : "";
  // Each visit to the Authorize step notes what the node holds then
  // (signedElsewhere).
  if (S.path === "/setup/authorize") S.authAtOpen = undefined;
  S.flashMsg = null;
  // A new visit reads the peak's count again.
  if (S.path !== "/setup/done") S.peakCount = null;
  render(true);
  refresh(false);
}

document.addEventListener("click", (ev) => {
  const a = ev.target.closest && ev.target.closest("a[data-nav]");
  if (!a || ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
  const url = new URL(a.href, location.href);
  if (url.origin !== location.origin) return;
  ev.preventDefault();
  // a link to the same page with another query (Chain without its
  // ?proposer=, rc.19) is another page too (chainpage.js opensPage)
  if (opensPage(url, S)) {
    if (url.pathname !== "/grant") S.grantPlan = null;
    go(url.pathname + url.search + url.hash, true);
  } else if (url.hash) {
    S.wantHash = url.hash.slice(1);
    S.hashScrolled = false;
    followHash();
  }
});
window.addEventListener("popstate", () => go(location.pathname + location.search + location.hash, false));
// A page that comes back into view reads the node at once: a hidden page's
// timers run as seldom as once a minute (the app's window behind a browser,
// or minimized), and the holder looks at it just after doing something
// elsewhere (rc.5: the app's window stayed on Authorize after the
// browser signed).
let lastWake = 0;
function wake() {
  if (document.visibilityState === "hidden" || Date.now() - lastWake < 1000) return;
  lastWake = Date.now();
  refresh(true);
}
document.addEventListener("visibilitychange", wake);
window.addEventListener("focus", wake);

// ---------------------------------------------------------------- start
async function start() {
  // Every module loaded: boot.js's watchdog stands down.
  document.documentElement.setAttribute("data-started", "1");
  applyTheme();
  try {
    await loadSession();
  } catch (_) {
    clear(root);
    root.appendChild(h("p.loading", tr("This validator isn't answering. Check that it is running.")));
    window.setTimeout(start, 3000);
    return;
  }
  if (location.hash) S.wantHash = location.hash.slice(1);
  const words = loginWords();
  if (words && S.session.reads) S.flashMsg = [true, words];
  await refresh(true);
  if (location.search && !new URLSearchParams(location.search).get("t") && !keepsQuery(location.pathname, location.search)) history.replaceState(null, "", location.pathname);
  window.setInterval(tick, 1000);
  window.setInterval(() => { refresh(false); }, 1000);
}

start();
