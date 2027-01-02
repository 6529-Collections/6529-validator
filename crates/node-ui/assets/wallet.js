import { tr } from "./language.js";
// The 6529 wallet in the validator app (DESIGN.md Part C): sign-up with a
// passkey and a recovery code, the wallet's home page, paying, the signers
// and their rules, Lock, losing a computer, protecting a MetaMask wallet,
// the devices list and the wallet's records. The words are wallet-words.js's,
// the rules wallet-rules.js's, the bytes passkey.js's, the node's routes
// wallet-api.js's. Every figure comes from this validator's own node and the
// chain; nothing is looked up on 6529.io.
//
// Passkeys need the page at its localhost address (127.0.0.1 is refused
// as an rpId by every browser) and a browser that offers them: the app's
// window may not, so a signing step opens in the browser, signed in, as
// Authorize and Send do.

import { h, s, icon, btn, copyText, postJson, getJson, qrCode, lineOnce, UNREAD } from "./lib.js";
import { testHandleFormat, paymentAddress, isTestHandle, matchesHandle, displayHandle, levelHandles, lookupHandle, isHandle, parseAmount, isAddress, checksumOk, units, keccak256, checksummed } from "./chain.js";
import { sessionLink, inApp, discover, foundWallets } from "./grant.js";
import * as PK from "./passkey.js";
import * as R from "./wallet-rules.js";
import * as W from "./wallet-words.js";
import * as API from "./wallet-api.js";
import { objectId } from "./p256.js";
import { nonceSpace, spaceOfHeader } from "./pending.js";

const lc = (a) => String(a || "").toLowerCase();
const ZERO32 = "0x" + "0".repeat(64);
export const isWalletPath = (p) => p === "/wallet" || p.startsWith("/wallet/");

// ---------------------------------------------------------------- state
// Read again when the identity switch picks another identity: each one's
// wallets are its own (wallet-api.js walletIdentity).
function st(S) {
  if (!API.wlIsPicked(S)) S.wl = { mem: API.loadMemory(S), scope: API.walletIdentity(S), reads: {}, flow: {}, req: 0, msg: null };
  return S.wl;
}
export const resetWallet = (S) => { S.wl = null; };
// The wallets this computer remembers, for the proposal page's member
// approvals (memberapprove.js).
export const walletMemory = (S) => st(S).mem;
const current = (S) => { const m = st(S).mem; return (m.wallets || [])[0] || null; };
// The identity page, for an identity whose wallets are on the chain: idpage.js
// gives it ({ page(S, A), wallets(S) }), so this file needs neither it nor
// identity.js.
let idHook = null;
export const useIdentityPage = (hook) => { idHook = hook; };
// The Wallet pages that are theirs alone, with or without a wallet here.
const OWN_PAGES = new Set(["/wallet/new", "/wallet/join", "/wallet/lost", "/wallet/help", "/wallet/protect"]);
// A Wallet page with no wallet on this computer, which goes to the identity
// page when the identity has wallets on the chain: app.js runs Identity's
// reads and the identity page's for it, on a fresh load too.
export const walletToIdentity = (S) => isWalletPath(S.path) && S.path !== "/wallet" && !OWN_PAGES.has(S.path) && !current(S);
// What the chain holds of a sign-up in progress (S.wlPend[a]): its rules
// (the policy, or false) and whether an identity is bound to its wallet;
// a key is there once its read answered.
export const pendChainOf = (S, a) => (S && S.wlPend && S.wlPend[lc(a)]) || null;
// Whether this browser knows the code in force: a code the rules name
// (their backup member) is one this browser saved itself, not one only the
// node's copy names. Rules changed since the sign-up (a raised limit, a
// recovery contact) count the same. Only then is the record of no more use
// here.
export function ownCodeKnown(a, policy) {
  if (!policy || !Array.isArray(policy.members)) return false;
  let roles;
  try { roles = R.rolesOf(policy); } catch (_) { return false; }
  const codes = new Set(API.knownSigners(API.walletOf(API.ownMemory(), a) || {}).filter((x) => x.keyType === 5).map((x) => lc(x.keyAddress)));
  return roles.backup.some((m) => codes.has(lc(m.address)));
}
// A sign-up this computer started that is done: the wallet's rules and an
// identity for it are on the chain (as resumeSignup counts it), and this
// browser knows the rules' code. Rules and identity there but the code not
// known here: still Finish's, which types the code back (earlierRules).
export const pendingDone = (S, a) => { const c = pendChainOf(S, a); return !!(c && c.rules && c.identity && ownCodeKnown(a, c.rules)); };
// A sign-up still to finish in this browser: its record, unless done, and
// only where this browser holds the wallet's passkey.
const livePending = (S) => { const p = st(S).mem.pending; return p && p.address && !pendingDone(S, p.address) && API.holdsPasskey(API.ownMemory(), p.address) ? p : null; };
// One started in another window of this node: the line, never its Finish;
// and no line once its rules and an identity for its wallet are on the
// chain (as idneeds.js counts it), though only the window that holds its
// passkey clears the record.
const elsewherePending = (S) => {
  const p = st(S).mem.pending;
  if (!p || !p.address || API.holdsPasskey(API.ownMemory(), p.address)) return null;
  const c = pendChainOf(S, p.address);
  return c && c.rules && c.identity ? null : p;
};
// What the chain says of the sign-up in progress; once it is done, the
// record is cleared, here and on the node. The page is drawn again only
// when the answer changed or the record was cleared, not at every read
// through the sign-up's own steps.
function pendSeen(S, a, k, v, dirty) {
  const all = (S.wlPend = S.wlPend || {});
  const had = all[a] || {};
  const same = k in had && pendSame(had[k], v);
  all[a] = { ...had, [k]: v };
  const p = st(S).mem.pending;
  const done = !!(p && lc(p.address) === a && pendingDone(S, a));
  if (done) {
    st(S).mem = API.clearPending(st(S).mem);
    API.saveMemory(S, st(S).mem).catch(() => {});
  }
  if (!same || done) dirty();
}
// Two answers of one read alike: the same value, or the same rules.
function pendSame(x, y) {
  if (x === y) return true;
  if (!x || !y || typeof x !== "object" || typeof y !== "object") return false;
  try { return rulesCanon(x) === rulesCanon(y); } catch (_) { return false; }
}
// This validator's identity's wallets on the chain, once its screen is read.
const chainWallets = (S) => (idHook ? idHook.wallets(S) : []);
const readOf = (S, a) => (a ? st(S).reads[lc(a)] : undefined);
const now = () => Date.now();
const pf = () => W.platformOf();
// The node's time, as the other pages read it (send.js nodeNow).
const nodeMs = (S) => Math.round((S && typeof S.now === "function" ? S.now() : Date.now() / 1000) * 1000);
// Every draft this tab signs comes through here: the node's draft of `req`,
// checked against the request and this chain (wallet-api.js checkDraft)
// before any passkey, code or MetaMask sees it. `o.mostFee`: the fee limit
// the page showed for it.
// draftCtx always checks the node's time against this computer's clock,
// including on a test network, and reads the chain again before signing.
export const draftFor = (S, req, o = {}) => (chainRead(S) ? API.draft(req, API.draftCtx(S, o)) : Promise.reject(saying(CHAIN_WAIT)));
// The chain's network and rules, read: until they are, nothing is drafted.
const chainRead = (S) => !!(S && S.chain && S.chain.network_id && S.chain.rule_version != null);
const CHAIN_WAIT = "This app is still reading the 6529 network. Try again in a moment.";
// The chain's time (ms) while the node's chain read is up: its finalized
// block's time, or its head's before any block is final; null unless its
// GET /chain answered last (app.js S.chainAt) within CHAIN_UP_MS and the
// node itself answers. A node that has just restarted answers 503 there
// until it has read its chain again, and meanwhile may answer 404 for a
// transaction already in a block.
export const CHAIN_UP_MS = 20_000;
const chainTime = (S) => {
  const c = chainRead(S) && !S.lost ? S.chain : null;
  const at = c && (c.finalized && Number(c.finalized.time) > 0 ? c.finalized : c.head);
  return at && Number(at.time) > 0 && Number(S.chainAt) > 0 && now() - Number(S.chainAt) < CHAIN_UP_MS ? Number(at.time) : null;
};
// The height of the chain's latest final block while the read is up (as
// chainTime); null before any block is final.
const finalHeight = (S) => {
  const f = chainRead(S) && !S.lost && S.chain.finalized;
  return f && Number.isFinite(Number(f.height)) && Number(S.chainAt) > 0 && now() - Number(S.chainAt) < CHAIN_UP_MS ? Number(f.height) : null;
};

// The node's reads for the wallet pages: the remembered wallet's rules
// (stubbed route, wallet-api.js) and its balance, every 5 seconds; and a
// step the app's window opened in the browser, followed (handReads).
// `dirty`: what they read changes the page.
export function walletReads(S, get, dirty = () => {}) {
  handReads(S, get, dirty);
  for (const w0 of st(S).mem.wallets || []) {
    const m = adoptStateless(S, w0);
    // a sign-up's rules or identity "gone" in the last day: asked again by
    // its own txId, as it may still reach a block (confirmed: only to "in")
    // A payment gone: asked until it is settled; once settled, asked no
    // more, except once in a later session within its day, so one that
    // reached a block after all is a payment again (confirmed).
    // A payment refused in its block: asked until that block is final.
    const recent = (y) => (y.state === "failed" && y.kind === "payment" && !y.settled) || (y.state === "gone" && (((y.kind === "rules" || y.kind === "identity" || y.kind === "protect") && now() < Number(y.sentAt) + 86_400_000)
      || (y.kind === "payment" && (!y.settled || (!heardOf(S).has(lc(y.txId)) && now() < Number(y.sentAt) + 86_400_000)))));
    for (const x of (m.activity || []).filter((y) => y && y.txId && (y.state === "sent" || y.state === "asked" || recent(y))).slice(0, 4)) {
      const id = lc(x.txId);
      const asked = now();
      // heard: an answer, or a 404 (neither a block nor the pool has it);
      // a read that failed (a 503, no answer) says nothing about it, so a
      // settled payment's one read in a later session is used up only by
      // an answer (in a block, or 404)
      get(`wltx:${id}`, `${API.ID_API}/tx/${id}`, 4000, (v) => { heardOf(S).add(id); confirmed(S, m.address, id, (v && v.data) || null, asked); },
        (e) => { if (e && e.status === 404) { heardOf(S).add(id); confirmed(S, m.address, id, null, asked); } });
    }
  }
  heldReads(S, get);
  // a sign-up in progress: done once its rules and an identity for its
  // wallet are on the chain (the wallet usually has an identity of its own)
  const pend = st(S).mem.pending;
  if (pend && /^0x[0-9a-fA-F]{40}$/.test(String(pend.address || ""))) {
    const pa = lc(pend.address);
    // its rules: from the wallet's own read below when it is the wallet these pages show
    const cur = current(S);
    if (!cur || lc(cur.address) !== pa) get(`wlpendr:${pa}`, `${API.WALLETS}/${pa}?at=head`, 30000, (v) => pendSeen(S, pa, "rules", (v && v.data && v.data.policy) || false, dirty), (e) => { if (API.noRules(e)) pendSeen(S, pa, "rules", false, dirty); });
    get(`wlpendi:${pa}`, `${API.ID_API}/identities/by-wallet/${pa}?at=head`, 30000, (v) => pendSeen(S, pa, "identity", !!(v && v.data && v.data.principalId), dirty), (e) => { if (e && e.status === 404) pendSeen(S, pa, "identity", false, dirty); });
  }
  for (const hp of st(S).mem.helps || []) {
    const a = lc(hp.wallet);
    get(`wlhelp:${a}`, `${API.WALLETS}/${a}?at=head`, 15000, (v) => { st(S).reads[a] = { known: true, ...(v.data || {}) }; }, () => {});
  }
  const lw = st(S).flow.lost && st(S).flow.lost.wallet;
  if (lw) get(`wllost:${lw}`, `${API.WALLETS}/${lw}?at=head`, 5000, (v) => { st(S).reads[lw] = { known: true, ...(v.data || {}) }; }, (e) => { st(S).reads[lw] = { known: false, failed: !(e && e.status === 404) }; });
  const w = current(S);
  if (!w) return;
  const a = lc(w.address);
  const pendHere = st(S).mem.pending && lc(st(S).mem.pending.address) === a;
  get(`wl:${a}`, `${API.WALLETS}/${a}?at=head`, 5000, (v) => { st(S).reads[a] = { ...(st(S).reads[a] || {}), known: true, failed: false, noRules: false, ...(v.data || {}) }; protectDone(S, a, st(S).reads[a]); if (pendHere) pendSeen(S, a, "rules", (v && v.data && v.data.policy) || false, dirty); },
    (e) => { const none = API.noRules(e); st(S).reads[a] = { ...(st(S).reads[a] || {}), known: false, failed: !(e && e.status === 404), noRules: none, ...(none ? { policy: null } : {}) }; if (pendHere && none) pendSeen(S, a, "rules", false, dirty); });
  if (S.path === "/wallet/devices") get(`wlkeys:${a}`, `${API.WALLETS}/${a}/keys?at=head`, 30000, (v) => { st(S).keys = v.data || null; }, () => { st(S).keys = null; });
  get(`wlacct:${a}`, `/api/v1/chain/account/${a}`, 5000, (v) => { const r = st(S).reads[a] || {}; st(S).reads[a] = { ...r, balance: r.balance !== undefined && r.known ? r.balance : v.spendable }; }, () => {});
  // money sent before the wallet signed anything, still waiting for it
  // (rule version 11): null where the node has no such read
  get(`wlwait:${a}`, `${API.WAITING}/${a}?at=head`, 15000, (v) => { st(S).reads[a] = { ...(st(S).reads[a] || {}), waiting: API.waitingOf(v && typeof v === "object" && "data" in v ? v.data : v, a) || undefined }; },
    (e) => { st(S).reads[a] = { ...(st(S).reads[a] || {}), waiting: e && e.status === 404 ? null : undefined }; });
}
// A sign-up's gap: its rules gone (the node answered for their own txId
// that neither a block nor its pool has them, past SENT_GONE_MS), while the
// identity sent with them, the next number after theirs, is still in the
// node's pool by its own txId, inside its own window. Nothing can take the
// rules' place in this wallet's own numbers but the rules sent again: until
// they are, the identity waits. Only this browser's records, by their
// txIds, and the node's answers about those txIds make it: a read of the
// wallet makes none. { rules, identity }, else null.
export function signupGap(S, w, t0 = now()) {
  const act = (w && w.activity) || [];
  const rules = act.find((x) => x && x.kind === "rules"), id = act.find((x) => x && x.kind === "identity");
  if (!rules || !id || rules.state !== "gone" || id.state !== "sent") return null;
  if (!/^\d+$/.test(String(rules.nonce)) || !/^\d+$/.test(String(id.nonce)) || BigInt(id.nonce) !== BigInt(rules.nonce) + 1n) return null;
  if (!(Number(id.until) > t0)) return null;
  const said = (st(S).said || {})[lc(id.txId)];
  return said === "pending" ? { rules, identity: id } : null;
}
// A sign-up whose rules didn't go through (their record refused in its
// block, or gone: the sent-then-in-a-block rule above), while the node
// says the wallet has no rules: { taken } (it took money in first), else
// null.
function unfinishedSignup(w, r) {
  const act = (w && w.activity) || [];
  // the node answered that the wallet has no rules: a read with no policy,
  // or its 404 `no_rules`; never a read that failed or a route it lacks
  if (!r || r.policy || !(r.known === true || r.noRules === true)) return null;
  const rules = act.find((x) => x.kind === "rules");
  if (!rules || (rules.state !== "failed" && rules.state !== "gone")) return null;
  return { taken: act.some((x) => x.kind === "taken") };
}

// A sign-up's rules record from before records kept a state (0.31.0 and
// 0.31.1 wrote `{ kind: "rules", limit, txId, at }`): adopted as sent when
// it was made, so the node's answer for its txId decides it as it decides
// any sent record (in a block "in", refused "failed", gone past
// SENT_GONE_MS on a 404, nothing on no answer). Only while the node's
// read of this wallet says it has no rules (404 `no_rules`): a working
// wallet's old record stays as it is, as a node started from a later
// checkpoint answers 404 for a transaction it never saw. A MetaMask
// wallet's record is its protect's, not a sign-up's, and stays as it is.
function adoptStateless(S, m) {
  const old = (x) => x && x.kind === "rules" && x.txId && !x.state;
  if (W.devOf(m).metamask || !(m.activity || []).some(old) || !(readOf(S, m.address) || {}).noRules) return m;
  const next = { ...m, activity: m.activity.map((x) => (old(x) ? { ...x, state: "sent", sentAt: Number(x.at) || now() } : x)) };
  // in its place in the list: the first wallet is the one the page shows
  st(S).mem = { ...st(S).mem, wallets: (st(S).mem.wallets || []).map((x) => (x === m ? next : x)) };
  API.saveMemory(S, st(S).mem).catch(() => {});
  return next;
}

// ---------------------------------------------------------------- the page
export function walletPage(S, A) {
  const p = S.path;
  const top = { on: "wallet", crumb: tr("Wallet") };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap.wlpage", kids)), tab: "wallet", title: tr("Wallet") });
  const c = S.chain;
  if (c === undefined) return wrap(h("p.loading", tr("Reading your wallet…")));
  // the identity page's Open this wallet on one wallet this computer
  // remembers (/wallet/home?wallet=0x…): that wallet is the one these pages
  // show and act on, its Lock, Unlock, daily limit and records
  if (p === "/wallet/home") openRemembered(S);
  sendHeld(S, A);
  const w = current(S);
  // the line a step opened in the browser leaves once it is done, on the
  // Wallet page it moved on to
  if (p !== "/wallet") st(S).handDone = null;
  if (p === "/wallet/join") return wrap(joinPage(S, A));
  if (p === "/wallet/lost") return wrap(lostPage(S, A, w));
  if (p === "/wallet/help") return wrap(helpPage(S, A));
  // MetaMask's wallet needs none of this computer's: its page opens with
  // no wallet here and while a sign-up is unfinished
  if (p === "/wallet/protect") return wrap(protectPage(S, A));
  // a sign-up the page closed before its approval goes on as one
  // (one the identity already holds on the chain is done, whatever this
  // browser kept: a sign-up an older page finished and never cleared)
  const lp = livePending(S);
  const started = lp && w && lc(lp.address) === lc(w.address) && !chainWallets(S).some((x) => lc(x) === lc(w.address));
  // an identity with wallets on the chain, none of them on this computer:
  // the identity page lists them with their balances (Reading… while the
  // identity is read, a fresh load too); making a wallet is /wallet/new's,
  // and the page's when there's no identity
  if (!w && !started && p !== "/wallet/new" && idHook) {
    const sc = idHook.screen(S);
    if (sc === "loading") return wrap(h("p.loading", tr("Reading your wallet…")));
    if (sc === "identity" && chainWallets(S).length) return idHook.page(S, A);
  }
  if (!w || started || p === "/wallet/new") return wrap(signupPage(S, A));
  // In the app's window a wallet's own change needs Windows Hello or Touch
  // ID, or the wallet app that approves for it: the step opens in the
  // browser, at its own page
  if (inApp(S) && IN_BROWSER[p]) {
    const title = p === "/wallet/lock" && lockedOf(S, w.address) ? tr("Unlock your wallet") : IN_BROWSER[p];
    return wrap(...head(title), msgLine(S), handCard(S, A, p, W.devOf(API.walletOf(st(S).mem, w.address) || w).metamask ? "app" : "approve"));
  }
  if (p === "/wallet/pay") return wrap(payPage(S, A, w));
  if (p === "/wallet/request") return wrap(requestPage(S, A, w));
  if (p === "/wallet/lock") return wrap(lockPage(S, A, w));
  if (p === "/wallet/contact") return wrap(contactPage(S, A, w));
  if (p === "/wallet/limit") return wrap(limitPage(S, A, w));
  if (p === "/wallet/replace") return wrap(replacePage(S, A, w));
  if (p === "/wallet/stop") return wrap(stopPage(S, A, w));
  if (p === "/wallet/devices") return wrap(devicesPage(S, A, w));
  if (p === "/wallet/activity") return wrap(activityPage(S, A, w));
  if (p === "/wallet/check") return wrap(checkPage(S, A, w));
  return wrap(doneLine(S), otherSignup(S, w), homePage(S, A, w));
}
// Another wallet's sign-up this browser started and hasn't finished, on the
// home of the wallet that stays first (placeMade): said once, with the way
// to finish it.
function otherSignup(S, w) {
  const p = livePending(S);
  if (!p || lc(p.address) === lc(w.address)) return null;
  return h("p.cap.mb12", W.SIGNUP.otherStarted(W.when(p.startedMs).split(",")[0]), " ", h("a", { href: "/wallet/new", "data-nav": "" }, tr("Finish it")));
}

// The wallet a link names, first in this tab's list of the wallets this
// computer remembers, so the wallet's own pages are that wallet's. Only a
// wallet already remembered here; the list itself is unchanged otherwise.
export function openRemembered(S) {
  const q = typeof location !== "undefined" && location.search ? new URLSearchParams(location.search).get("wallet") : null;
  if (!q || !/^0x[0-9a-fA-F]{40}$/.test(q)) return false;
  const m = st(S).mem, list = m.wallets || [];
  const i = list.findIndex((x) => x && lc(x.address) === lc(q));
  if (i <= 0) return i === 0;
  st(S).mem = { ...m, wallets: [list[i], ...list.slice(0, i), ...list.slice(i + 1)] };
  st(S).msg = null;
  return true;
}
const head = (title, lede) => [h("div.eyebrow1.mb12", h("span.label", tr("Wallet"))), h("h1.h1.mb12", title), lede ? h("p.lede", lede) : null];
// A message: [bad, words, detail (for Details), txId (the record a change of
// state was about, confirmed's)].
const msgView = (m) => h("div.wlmsg", h("p.statehead" + (m[0] ? ".bad" : ""), { role: m[0] ? "alert" : "status" }, m[1]),
  m[2] ? h("details.wlwhy", h("summary.cap", tr("Details")), h("p.cap.mono", m[2])) : null);
const msgLine = (S) => (st(S).msg ? msgView(st(S).msg) : null);
const say = (S, A, bad, words, detail = null) => { st(S).msg = words ? [bad, words, detail] : null; A.rerender(); };
// A refusal in plain words; what the chain or the browser said goes behind
// Details (SHOULD 2).
// An error whose message is the words to show.
const saying = (t) => Object.assign(new Error(t), { words: t });

// ---------------------------------------------------------------- sent, then in a block
// The validator taking a change is no more than "sent": a change counts
// as done only once a block on the 6529 network holds it. Each record a
// change of this tab writes is "sent" until walletReads
// hears from the validator that a block has it ("in"), that its block
// refused it ("failed"), or that the network no longer has it ("gone").
// Until then the home page says "Sent. Confirming…", and plainly when it
// didn't go through, with what to do next. A recovery that asks the
// contact is "asked" until a block has it: the contact's app sends it, so
// a 404 is normal then, and past the link's expiry it is "expired".
export const SENT_GONE_MS = 120_000;
// A change's window closes within the hour by default: one still unconfirmed
// after this long gets no "started" or "locked", and the words say so.
export const SENT_UNANSWERED_MS = 70 * 60_000;
const sentRec = (rec) => ({ ...rec, state: "sent", sentAt: now() });
const CONFIRM = {
  recovery: ["your recovery", "Your wallet's rules are unchanged. Start your recovery again."],
  lock: ["the lock", "Your wallet isn't locked. Lock it again."],
  unlock: ["the unlock", "Your wallet is still locked. Unlock it again."],
  stopped: ["the stop", "The change is still waiting. Stop it again."],
  limit: ["your new daily limit", "Your daily limit is unchanged. Change it again."],
  "signer-removed": ["the removal", "Nothing was removed. Remove it again."],
  "autoapprove-ended": ["the end of Auto-approve", "Auto-approve is still on. End it again."],
  // the sign-up's two
  rules: ["your wallet's rules", "Finish setting up your wallet."],
  identity: ["your identity", "Finish setting up your wallet."],
  // a payment: nothing paid until a block has it
  payment: ["the payment", "Nothing was paid. Pay again."],
  // a wallet app's wallet's first rules (its daily limit): no Finish; the
  // home page's own button opens the Daily limit page again once the try is over
  protect: ["this wallet's daily limit", "Set a daily limit again."],
};
const confirmOf = (rec) => CONFIRM[rec.kind] || ["this change", "Nothing changed. Try again."];
// A MetaMask wallet's protect from this computer that can still go through:
// sent, or gone from this node alone (its peers can still hold it), until
// its own window ends (its signed header's expiresAt, on the node's clock)
// with half a minute for the answer and the ten minutes this computer's
// clock may run ahead of the node's (a draft allows that much, wallet-api.js
// CLOCK_ROOM_MS). A record with no window: the hour a draft is valid from
// when it was sent, with the same ten minutes, and the words say "about".
// Until then nothing offers to protect the wallet again: a second try at
// the same number with a new code would contest the first, or the first
// would land with the old paper as its backup.
const PROTECT_ANSWER_MS = 30_000;
const protectEnd = (rec) => (Number(rec && rec.until) > 0 ? Number(rec.until) + PROTECT_ANSWER_MS + API.CLOCK_ROOM_MS : Number((rec && (rec.sentAt || rec.at)) || now()) + API.DRAFT_VALID_MS + API.CLOCK_ROOM_MS);
const protectOut = (rec, t0 = now()) => !!rec && rec.kind === "protect" && (rec.state === "sent" || rec.state === "gone") && t0 < protectEnd(rec);
const protectOutWords = (rec) => tr`Your daily limit from the last try can still go through. Check back after ${Number(rec && rec.until) > 0 ? "" : "about "}${W.when(protectEnd(rec))}.`;
const EXPIRED = "Your recovery contact didn't approve in time. Your wallet's rules are unchanged. Start your recovery again.";
const WHY_REFUSED = {
  WEAKENING_PENDING: "a change to this wallet's rules is already waiting",
  RECOVERY_PENDING: "a recovery of this wallet is already waiting",
  WALLET_LOCKED: "the wallet is locked",
};
// the code itself goes in Details
const whyRefused = (name) => WHY_REFUSED[name] || "the 6529 network refused it in its block";
const upFirst = (t) => t.charAt(0).toUpperCase() + t.slice(1);
// A payment's words. Nothing is called paid, or not paid, before it is
// settled: one the node no longer has can still reach the chain from a
// peer's pool until its window (its signed header's expiresAt) is over,
// with half a minute for the answer and the ten minutes this computer's
// clock may run ahead (protectEnd), and the page says so. Refused when it
// was run, its fee was still taken. No "Pay again" while the wallet is
// locked (`o.locked`).
export const PAY_STUCK_MS = 30 * 60_000;
export const PAY_STUCK_WORDS = "The 6529 network hasn't caught up yet, so this app can't tell whether the payment went through. It keeps checking.";
// A held payment that may have gone, by why it is "sent" (heldSent's `why`).
export const CANCELLED_THERE = "Cancelled from another place. This app didn't send it.";
export const PAY_UNSURE = {
  missing: "Checking whether the payment was sent…",
  refused: "Checking whether the payment was sent…",
  lost: "Checking whether the payment went through…",
  cancel: "Too late to cancel: it may have been sent already. Checking with the 6529 network…",
};
function payWords(rec, t0, heard, o = {}) {
  const again = o.locked || !rec.settled ? "" : " Pay again.";
  // cancelled from another place: this app didn't send it, and can't tell
  // more than that
  if (rec.state === "cancelled") return [false, rec.cancelledThere ? CANCELLED_THERE : tr("Cancelled before it was sent. Nothing was paid.")];
  if (rec.state === "failed") return [true, tr`The payment didn't go through: ${WHY_REFUSED[rec.why] || "the 6529 network refused it"}.${rec.settled ? " Its fee was still taken." : ""}${again}`];
  if (rec.state === "gone" && rec.settled) return [true, tr`The payment didn't go through: the 6529 network no longer has it, and its time to go through is over. Nothing was paid.${again}`];
  if (rec.state === "sent" && t0 < Number(rec.sentAt) + SENT_UNANSWERED_MS) return [false, PAY_UNSURE[rec.unsure] || tr("Sent. Confirming the payment with the 6529 network…")];
  if (rec.state === "sent" && !(heard && heard.has(lc(rec.txId)))) return [false, tr("Checking with the 6529 network…")];
  if (rec.state !== "sent" && rec.state !== "gone") return null;
  if (t0 < protectEnd(rec)) return [false, tr`The payment can still go through: the 6529 network may still have it. Check back after ${Number(rec.until) > 0 ? "" : "about "}${W.when(protectEnd(rec))}.`];
  // long past its window and still not settled: the chain this validator
  // reads hasn't caught up (or its read is down)
  if (t0 >= protectEnd(rec) + PAY_STUCK_MS && heard && heard.has(lc(rec.txId))) return [false, PAY_STUCK_WORDS];
  return [false, tr("Checking the payment with the 6529 network…")];
}
// Whether the wallet's rules lock it now, by the node's read.
const lockedOf = (S, a) => { const r = readOf(S, a); return !!(r && r.policy && R.lockState(r.lock, r.pending && r.pending.kind === "recovery" ? r.pending : null, now()).locked); };
// The words for a record sent, asked, refused or gone: [bad, words]; null
// once in a block. `heard`: the transactions this session asked about and
// had an answer for; past the window, one not yet asked is being checked.
// `o.idOut`: the sign-up's identity can still go through (signupOut).
// While it can, nothing says to finish setting up, as the page offers no
// Finish then: a sign-up record's line ends at what happened, and the
// identity gone from this node before its end has its own words, as a
// protect has.
export function confirmWords(rec, t0 = now(), heard = null, o = {}) {
  if (rec.kind === "payment") return payWords(rec, t0, heard, o);
  const [what, step] = confirmOf(rec);
  const held = (rec.kind === "rules" || rec.kind === "identity") && (!!o.idOut || (rec.kind === "identity" && identityOut(rec, t0)));
  const next = held ? "" : ` ${step}`;
  if (rec.state === "asked" && t0 >= Number(rec.until)) {
    return heard && heard.has(lc(rec.txId)) ? [true, EXPIRED] : [false, tr("Checking with the 6529 network…")];
  }
  if (rec.state === "asked") return [false, tr`Waiting for ${rec.contact || "your recovery contact"} to approve your recovery.`];
  if (rec.state === "expired") return [true, EXPIRED];
  // a protect past its window (protectEnd) with nothing heard of it, once
  // the wallet's own read has answered that it has no rules (`o.noRules`):
  // no block can take it any more, so its time is over, said as for one
  // gone past its window, beside "Protect this wallet again". Before that
  // read answers, or while it fails, it is still being checked.
  if (rec.state === "sent" && rec.kind === "protect" && o.noRules && t0 >= protectEnd(rec) && !(heard && heard.has(lc(rec.txId)))) {
    return [true, tr`${upFirst(what)} isn't in place, and its time to go through is over.${next}`];
  }
  if (rec.state === "sent" && t0 >= Number(rec.sentAt) + SENT_UNANSWERED_MS) {
    if (!(heard && heard.has(lc(rec.txId)))) return [false, tr("Checking with the 6529 network…")];
    return [true, tr`${upFirst(what)} isn't confirmed: your validator hasn't said whether a block has it.${next}`];
  }
  if (rec.state === "sent") return [false, tr`Sent. Confirming ${what} with the 6529 network…`];
  if (rec.state === "failed") return [true, tr`${upFirst(what)} didn't go through: ${whyRefused(rec.why)}.${next}`];
  if (rec.state === "gone" && rec.kind === "protect" && t0 < protectEnd(rec)) return [false, protectOutWords(rec)];
  if (rec.state === "gone" && rec.kind === "identity" && identityOut(rec, t0)) return [false, outWords(rec, t0)];
  // the rules gone from this node while that try's identity can still go
  // through: the identity waits for them, so they may yet reach a block
  if (rec.state === "gone" && held && rec.kind === "rules") return [true, tr`${upFirst(what)} haven't reached a block.`];
  if (rec.state === "gone") return [true, tr`${upFirst(what)} didn't reach a block: the 6529 network no longer has it.${next}`];
  return null;
}
// The home page's lines: the records of the last day not yet in a block,
// or refused. `skip`: a kind of record whose words the page shows in a
// place of their own (the sign-up's identity while it is out).
// confirmRows gives each with its record's txId: { txId, bad, words }.
// `wo`: confirmWords' other options (`locked`, noRules).
const confirmRows = (mem, t0 = now(), heard = null, skip = null, wo = {}) => {
  const idOut = signupOut(mem, t0);
  return ((mem && mem.activity) || []).filter((x) => x && x.txId && x.state && x.state !== "in" && x.state !== "cancelled" && Number(x.until || x.sentAt) + 86_400_000 > t0)
    .slice(0, 3).filter((x) => x.kind !== skip).map((x) => { const c = confirmWords(x, t0, heard, { ...wo, idOut }); return c ? { txId: lc(x.txId), bad: c[0], words: c[1] } : null; }).filter(Boolean);
};
// Whether the wallet's own read at the head has answered that it has no
// rules (a read with none, or the node's 404): never before it answers,
// nor while it fails.
const noRulesRead = (r) => !!r && r.known !== undefined && !r.failed && !r.policy;
const heardOf = (S) => st(S).heard || (st(S).heard = new Set());
// The home page's message and its records' lines (`rows`, confirmRows'),
// each said once. The message the last change of state left names its
// record; while that record's line shows, the message says the line's words
// as they are now (never a state since passed), keeps its Details, and the
// line isn't drawn again. A message with a line's words is that line too.
// `also`: words the page shows in a place of their own, so no message
// repeats them.
function homeSaid(S, rows, also = null) {
  const lineOf = (x) => h("p.statehead" + (x.bad ? ".bad" : ""), { role: x.bad ? "alert" : "status" }, x.words);
  const m = st(S).msg;
  if (!m || (also && m[1] === also)) return { msg: null, lines: rows.map(lineOf) };
  // its own record's line first, by txId; else a line with its words
  const own = (m[3] && rows.find((x) => x.txId === m[3])) || rows.find((x) => x.words === m[1]);
  return { msg: msgView(own ? [own.bad, own.words, m[2]] : m), lines: rows.filter((x) => x !== own).map(lineOf) };
}
// A held payment the node or this page has sent, or that may have gone
// (`o.why`: "missing" from the node's list, "refused" or "lost" at a send,
// "cancel" too late to cancel): its record is "sent" from here, and GET /tx
// decides, as for a payment sent at once. Written once: a record that has
// a state already is left as it is. `o.until`: its window, for a record
// kept before it carried one.
function heldSent(S, address, txId, o = {}) {
  const mem = API.walletOf(st(S).mem, address);
  const a = mem && (mem.activity || []).find((x) => x && x.kind === "payment" && x.txId && lc(x.txId) === lc(txId));
  if (!a || a.state) return a || null;
  const next = { ...sentRec(a), ...(o.why ? { unsure: o.why } : {}), ...(!(Number(a.until) > 0) && Number(o.until) > 0 ? { until: Number(o.until) } : {}) };
  st(S).mem = API.upsertWallet(st(S).mem, { ...mem, activity: mem.activity.map((x) => (x === a ? next : x)) });
  API.saveMemory(S, st(S).mem).catch(() => {});
  return next;
}
// A request's paid mark for one payment (`txId`): each payment marks the
// request with its own txId, and only that payment's mark is taken off,
// so a payment that didn't go through never unmarks a request another
// payment paid.
const markOf = (txId) => (x) => !!x && !!x.txId && lc(x.txId) === lc(txId);
// The only way a request's mark comes off, for exactly two reasons:
// "settled", its payment can no longer go through (payOver, or refused in
// a block that is final: confirmed()); "cancelled", a cancel made before
// it was sent (the node's 200 for one it still held, or this page's own
// that no tab has tried to send). Any other reason keeps the mark: every
// other answer leaves the payment "sent", and GET /tx decides.
const UNMARK_REASONS = ["settled", "cancelled"];
export function unmarkRequest(S, address, txId, reason) {
  if (!UNMARK_REASONS.includes(reason)) return false;
  const mem = API.walletOf(st(S).mem, address);
  if (!mem || !(mem.paidRequests || []).some(markOf(txId))) return false;
  st(S).mem = API.upsertWallet(st(S).mem, { ...mem, paidRequests: mem.paidRequests.filter((x) => !markOf(txId)(x)), unmarked: API.tombsOf([...(mem.unmarked || []), { txId: lc(txId), at: now() }]) });
  return true;
}
// Held payments whose time has come and whose record has no state yet: the
// node's list of its held ones is read (every 10 seconds) while one of
// them is the node's. Sent by the node: the record is "sent" (heldSent).
// Refused by the node (its hold marks any answer but 200 so, a timeout
// after its pool took it among them), no longer in its list (it keeps them
// in memory only, so a restart empties it), or this page's own past its
// end: it may have gone, so it is "sent" too, and confirmed() settles it
// from GET /tx. No mark comes off here.
// The last state the node listed for each held entry: once the node prunes
// an entry, its line still says what was last known (a stop that didn't
// land by its end can't land later). Saved when it changes.
function noteHeldStates(S, list) {
  let changed = false;
  for (const m of st(S).mem.wallets || []) {
    for (const x of m.held || []) {
      const n = x && list ? list.find((e) => e && e.txId && lc(e.txId) === lc(x.txId)) : null;
      if (n && n.state && x.lastState !== n.state) { x.lastState = n.state; changed = true; }
      // a stop the node lists as cancelled, or a payment it lists so before
      // its time or while being handed over: the cancel's own rule, or, for a
      // stop with no cancel begun here, this page sends its own copy
      // (nodeCancelled)
      if (n && n.state === "cancelled" && !x.cancelled && !x.selfSend && !x.sentByPage) { nodeCancelled(S, m.address, x); changed = true; }
    }
  }
  if (changed) API.saveMemory(S, st(S).mem).catch(() => {});
}
// The node's final states for a held entry. One the node holds that is due,
// within an hour past its end and with no final state seen yet has the
// node's list read, a stop as well as a payment, so its last state is kept;
// so has one being handed over with no answer yet, from before its time.
const HELD_FINAL = ["sent", "failed", "refused", "not_landed", "cancelled"];
function heldReads(S, get) {
  const due = [];
  let watch = false;
  for (const m of st(S).mem.wallets || []) {
    for (const x of m.held || []) {
      const rec = x && x.kind === "payment" && !x.cancelled && !x.sentByPage && !x.unmarked && now() >= Number(x.sendAt)
        ? (m.activity || []).find((y) => y && y.txId && lc(y.txId) === lc(x.txId)) : null;
      if (rec && !rec.state) due.push([m.address, x]);
      // a stop the node holds: its list is read for its last state too
      if (x && x.byNode && !x.cancelled && now() >= Number(x.sendAt) && now() <= W.heldEnd(x) + 3_600_000 && !HELD_FINAL.includes(x.lastState)) watch = true;
      // one being handed over with no answer yet: the node may hold it, and
      // its list says so (or that it was cancelled) before its time
      if (x && !x.byNode && !x.cancelled && API.handingActive(x) && now() <= W.heldEnd(x) && !HELD_FINAL.includes(x.lastState)) watch = true;
    }
  }
  if (!due.length && !watch) return;
  const settle = (list) => {
    for (const [a, x] of due) {
      const n = list ? list.find((e) => e && lc(e.txId) === lc(x.txId)) : undefined;
      const until = W.heldEnd(x);
      if (n && (n.state === "sent" || n.state === "failed")) heldSent(S, a, x.txId, { until });
      else if (n && n.state === "refused") heldSent(S, a, x.txId, { why: "refused", until });
      // sent, its outcome not known yet, or no block seen by its end: it may
      // still go through
      else if (n && (n.state === "unconfirmed" || n.state === "not_landed")) heldSent(S, a, x.txId, { why: "lost", until });
      // cancelled at the node while it waited (another page here): a cancel
      // made before it was sent
      // (one a page here posted itself may still land: sent, GET /tx decides)
      else if (n && n.state === "cancelled") { if (!x.cancelled && !x.selfSend) nodeCancelled(S, a, x); API.saveMemory(S, st(S).mem).catch(() => {}); }
      else if (x.byNode ? !!list && !n : now() > until) heldSent(S, a, x.txId, { why: "missing", until });
    }
  };
  if (watch || due.some(([, x]) => x.byNode)) get("wlheld", API.HOLD, 10000, (v) => { const l = (v && v.data) || []; st(S).flow.heldList = l; noteHeldStates(S, l); settle(l); }, () => {});
  else settle(null);
}
// A payment the 6529 network can no longer take: its window over by the
// chain's final block (chainTime), with half a minute for the answer, and
// by this computer's clock with the ten minutes it may run ahead
// (protectEnd), decided only while the node's chain read is up.
const payOver = (S, rec) => {
  const ct = chainTime(S);
  return Number(rec.until) > 0 && ct != null && ct >= Number(rec.until) + PROTECT_ANSWER_MS && now() >= protectEnd(rec);
};
// What the validator said of a record's transaction (`t`, its /tx answer,
// or null when neither a block nor its pool holds it), asked at `asked`.
function confirmed(S, address, txId, t, asked = now()) {
  const mem = API.walletOf(st(S).mem, address);
  const rec = mem && (mem.activity || []).find((x) => x && x.txId && lc(x.txId) === lc(txId) && (x.state === "sent" || x.state === "asked" || x.state === "gone" || (x.state === "failed" && x.kind === "payment" && !x.settled)));
  if (!rec) return;
  const pay = rec.kind === "payment";
  // what the node last said of this record's own transaction: "pending"
  // while its pool holds it (signupGap reads it)
  (st(S).said || (st(S).said = {}))[lc(txId)] = t ? String(t.status || "") : null;
  // a 404 is normal while the contact hasn't sent it
  // A payment refused in a block that then left the chain (a fork, before
  // that block was final) and was never taken again: the node no longer
  // has it, so it is "gone", and payOver settles it.
  const state = t && t.status === "failed" ? "failed" : t && (t.status === "in_block" || t.status === "final") ? "in"
    : !t && rec.state === "sent" && now() >= Number(rec.sentAt) + SENT_GONE_MS ? "gone"
    : !t && pay && rec.state === "failed" && !rec.settled ? "gone"
    : !t && rec.state === "asked" && now() >= Number(rec.until) ? "expired" : null;
  // A payment gone past its window (payOver) is settled on two such
  // answers, the second asked at least CHAIN_UP_MS after the first, so the
  // chain read answered in between: one 404 from a node that has just
  // restarted, before it has read its chain again, settles nothing. While
  // payOver doesn't hold, the first answer is forgotten.
  let over = false, overAt;
  if (pay && !t && !rec.settled && (rec.state === "gone" || state === "gone")) {
    if (!payOver(S, rec)) overAt = rec.overAt ? 0 : undefined;
    else if (!(Number(rec.overAt) > 0)) overAt = now();
    else if (asked >= Number(rec.overAt) + CHAIN_UP_MS) over = true;
  }
  // Refused in its block: settled once that block is final (the chain's
  // final height has reached it), on two answers naming the same block,
  // the second asked at least CHAIN_UP_MS after the first, so a stale
  // answer from a branch the node has left, read after a newer /chain,
  // settles nothing.
  let fin = false, failSeen;
  if (pay && state === "failed") {
    const root = t.block ? lc(t.block) : `h${t.height}`;
    if (rec.failRoot !== root || !(Number(rec.failAt) > 0)) failSeen = { failRoot: root, failAt: asked };
    else {
      const fh = finalHeight(S);
      fin = fh != null && t.height != null && Number.isFinite(Number(t.height)) && fh >= Number(t.height) && asked >= Number(rec.failAt) + CHAIN_UP_MS;
    }
  }
  if ((!state || state === rec.state) && !over && overAt === undefined && !fin && !failSeen) return;
  const why = state === "failed" ? (t.result && t.result.name) || null : undefined;
  const next = { ...rec, ...(state ? { state } : {}), ...(why !== undefined ? { why } : {}), ...(overAt !== undefined ? { overAt: overAt || null } : {}),
    ...(state === "failed" && t.height != null ? { height: Number(t.height) } : {}), ...(failSeen || {}), ...(state === "gone" && rec.state === "failed" ? { failRoot: null, failAt: null } : {}) };
  // once a block has it, the bytes kept to send it again go
  if (state === "in" || state === "failed") { delete next.unsigned; delete next.signatures; }
  if (over || fin || (state === "failed" && !pay)) next.settled = true;
  // in a block after all (a settled payment read again in a later session):
  // a payment, and its request paid again
  if (state === "in" && pay) { next.settled = false; next.overAt = null; }
  // the request's mark: off once its payment is settled unpaid (gone past
  // its window, or refused in a final block), back if it reaches a block
  const marks = mem.paidRequests || [];
  const repay = pay && rec.requestId && state === "in" && !marks.some(markOf(rec.txId));
  st(S).mem = API.upsertWallet(st(S).mem, { ...mem, activity: mem.activity.map((x) => (x === rec ? next : x)),
    ...(repay ? { paidRequests: [...marks, { id: rec.requestId, at: rec.at || now(), txId: rec.txId, back: now() }] } : {}) });
  if (pay && rec.requestId && next.settled && state !== "in") unmarkRequest(S, address, rec.txId, "settled");
  API.saveMemory(S, st(S).mem).catch(() => {});
  // a recovery in a block has started; a change refused says so at once; a
  // payment's words go once it is in a block
  if (state === "in" && rec.kind === "recovery") {
    st(S).msg = [false, tr`Your recovery has started. This computer takes over on ${W.when(rec.at)}, unless it's stopped. ${W.RECEIVE_WHILE}`, null];
  } else if (state === "in") {
    const m = st(S).msg;
    if (m && m[3] && m[3] === lc(rec.txId)) st(S).msg = null;
  } else if ((state && state !== rec.state) || over || fin) {
    // the sign-up's identity gone while it can still go through: its words
    // stand in the home page's own place for them, not here too
    const after = { ...mem, activity: mem.activity.map((x) => (x === rec ? next : x)) };
    if (!(next.kind === "identity" && identityOut(next))) {
      const [bad, words] = confirmWords(next, now(), heardOf(S), { locked: lockedOf(S, address), idOut: signupOut(after) });
      st(S).msg = [bad, words, next.why || null, lc(rec.txId)];
    }
  }
}
const FAIL_WORDS = (e, d = null) => (e && e.kind === "cancelled" ? W.SIGNUP.cancelledApprove : API.refusalWords(e, d ? d.dev : undefined));
// The approval line (the designer, 30 Nov): one sentence on every Approve
// screen, and "Why?" opens what the prompt shows and doesn't.
export const approveLine = (platform, handle, what, name = null) => h("div.wlapprove.mt8", h("p.cap.m0", W.APPROVE_LINE),
  h("details.wlwhy", h("summary.cap", tr("Why?")), h("p.cap", W.promptLine(platform, handle, what, name))));
// The same line for a wallet's own change: MetaMask's words when MetaMask is
// its everyday signer.
const approveFor = (S, w, what) => (W.devOf(API.walletOf(st(S).mem, w.address) || w).metamask
  ? h("p.cap.mt8", tr`${W.devOf(API.walletOf(st(S).mem, w.address) || w).Dev} will ask you to approve ${what}. It shows a list of fields, not words: check that it names this wallet's full address.`)
  : approveLine(pf(), w.handle || null, what, API.passkeyNameOf(API.walletOf(st(S).mem, w.address) || w)));
// The top bar's Back already goes to /wallet from every /wallet/* page
// (lib.js backParent), so the pages draw no second one.
const back = () => null;

// Passkeys only where this page can make and use them: at localhost, in a
// browser that offers them. Else the way there: in the app's window, one
// button that opens the step in the default browser, signed in, and the
// window follows the node until it is done (handCard, handReads); in a
// browser open at 127.0.0.1, the same tab at localhost (hereCard). `path`
// is the step's own page, with its #part if it has one; `step` says which
// step it is (wallet-words.js HAND.why).
// A wallet's own changes, each on its page: in the app's window, the way to
// the browser in their place (walletPage).
const IN_BROWSER = { "/wallet/pay": "Pay", "/wallet/request": "Request money", "/wallet/lock": "Lock your wallet", "/wallet/contact": "Add a recovery contact", "/wallet/limit": "Your daily limit", "/wallet/replace": "Replace a signer", "/wallet/stop": "Stop this change" };
const STEP_OF = { "/wallet/new": "new", "/wallet/lost": "lost", "/wallet/protect": "protect" };
export function passkeyPlace(S, A, path, step = STEP_OF[path] || "approve") {
  if (PK.pageRpId() && PK.hasWebAuthn()) return null;
  if (inApp(S)) return handCard(S, A, path, step);
  if (!PK.pageRpId()) return hereCard(S, A, path);
  return h("div.card.mt16", h("p.small.m0", W.SIGNUP.noPasskeys), h("div.btns.mt12", openButton(S, A, path, null, W.HAND.open)));
}

// ---------------------------------------------------------------- a step handed to the browser
// The page may make one-time links: a signed-in page of a running node
// (grant.js mayLink).
const mayLink = (S) => !!(S.session && S.session.admin && S.session.mode === "node");
// The node takes a page's path as the link's `next`, never its #part, which
// the browser keeps across the sign-in's redirect.
const splitHash = (path) => { const i = String(path).indexOf("#"); return i < 0 ? [path, ""] : [path.slice(0, i), path.slice(i)]; };
// This computer's one-time link to `path` at localhost (grant.js
// sessionLink: made ahead, so a press opens it at once), or null while it
// is being made.
// A link at 127.0.0.1 or [::1], moved to localhost on the same port and
// path: passkeys need a site name, and an IP address is none.
export function atLocalhost(link) {
  try {
    const u = new URL(link);
    if (u.hostname === "127.0.0.1" || u.hostname === "[::1]") u.hostname = "localhost";
    return u.href;
  } catch (_) { return link; }
}
function localLink(S, A, path) {
  const [next, hash] = splitHash(path);
  const link = sessionLink(S, A, next);
  return link ? atLocalhost(link) + hash : null;
}
// Why a press found no link yet, in words that stay true.
function noLinkWords(S, path) {
  const L = S.signLink;
  if (!mayLink(S)) return W.HAND.noLink;
  return L && L.next === splitHash(path)[0] && L.failed ? W.HAND.linkFailed : W.HAND.linkSlow;
}
// The step's button: the link opens it in the default browser (the app's
// window hands a target="_blank" link to it). A link works once, so after
// the press the next one is made afresh; a step the window follows starts
// its wait (startHand).
function openButton(S, A, path, step, label) {
  if (!mayLink(S)) return h("p.small.m0", W.HAND.noLink);
  const url = localLink(S, A, path);
  return h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer", "aria-disabled": url ? null : "true",
    onclick: (e) => {
      if (!url) { e.preventDefault(); const why = noLinkWords(S, path); A.flash(why, why !== W.HAND.linkSlow); return; }
      // after the press: a link drawn away during its own click opens nothing
      window.setTimeout(() => { S.signLink = null; startHand(S, A, step, path); }, 0);
    } }, icon("globe", ""), h("span", label));
}
// The wallet app the window knows by name: a browser wallet's signer saved
// under its own name. Else null, and the words name no single app.
const appName = (S) => {
  const k = (st(S).mem.wallets || []).flatMap((w) => (w && w.signers) || []).find((x) => x && x.keyType === 1 && x.label && x.label !== "MetaMask" && API.nameOk(x.label));
  return k ? k.label : null;
};
// The steps the window follows to their end; any other approval opens in the
// browser, and its own page follows it there.
const FOLLOWED = ["new", "find", "lost", "protect"];
function handCard(S, A, path, step) {
  const H = st(S).hand;
  if (H && H.step === step) return waitCard(S, A, H);
  return h("div.card.mt16.wlhand", h("p.small.m0", W.HAND.why(step, pf(), appName(S))), h("div.btns.mt12", openButton(S, A, path, step, W.HAND.open)));
}
// The link this window made works for 5 minutes (node-ui auth.rs
// LOCAL_LOGIN_TTL): past them, the wait offers a fresh one.
export const LINK_MS = 5 * 60_000;
// The wallets the node's record names, by address, each with its signers'
// key addresses.
function signerSets(list) {
  const m = new Map();
  for (const w of list || []) {
    if (!w || !w.address) continue;
    const had = m.get(lc(w.address)) || new Set();
    for (const x of w.signers || []) if (x && x.keyAddress) had.add(lc(x.keyAddress));
    m.set(lc(w.address), had);
  }
  return m;
}
const nodeWallets = (S) => (S.session && S.session.wallets && Array.isArray(S.session.wallets.wallets) ? S.session.wallets.wallets : []);
function startHand(S, A, step, path) {
  if (!FOLLOWED.includes(step)) return A.rerender();
  const H = st(S).hand;
  // pressed again: the same wait, from what the node held at the first press
  const before = H && H.step === step ? H.before : signerSets([...(st(S).mem.wallets || []), ...nodeWallets(S)]);
  const again = !!H && H.step === step;
  st(S).hand = { step, path, pressedMs: now(), since: again ? H.since : now(), late: false, before, list: again ? H.list : null, heads: {}, ids: {} };
  st(S).handDone = null;
  A.rerender();
}
function waitCard(S, A, H) {
  const late = H.late || now() - H.pressedMs >= LINK_MS;
  return h("div.card.tight.row.waitcard.mt16.wlwait", { role: "status" }, icon("busy", "g you"),
    h("div.grow", h("b", W.HAND.waitHead), h("p.small.dim.m0", W.HAND.waitLine),
      late ? h("p.small.mt8", W.HAND.expired) : null, late ? h("div.btns.mt8", openButton(S, A, H.path, H.step, W.HAND.again)) : null),
    btn(W.HAND.cancel, { cls: "btn-ghost btn-sm", on: () => { st(S).hand = null; A.rerender(); } }));
}
// What the browser's page added to the node's record since the first
// press: each wallet with a signer it didn't have. For a wallet made, found
// or got back, a passkey saved since that press (its createdMs, by this
// computer's clock, which the browser shares); for a wallet app's, the app
// or its new recovery code. A wallet the browser's page only remembered
// from before is none of these.
export const FRESH_MS = 60_000;
function changedWallets(H) {
  const out = [];
  for (const w of H.list || []) {
    if (!w || !w.address) continue;
    const had = H.before.get(lc(w.address)) || new Set();
    const added = (w.signers || []).filter((x) => x && x.keyAddress && !had.has(lc(x.keyAddress)));
    const counts = H.step === "protect" ? added.some((x) => x.keyType === 1 || x.keyType === 5)
      : added.some((x) => x.keyType === 6 && Number(x.createdMs) >= H.since - FRESH_MS);
    if (counts) out.push(w);
  }
  return out;
}
// Whether wallet read `r` (at the head, or final) holds the step's change
// for the node's record `w` of it. A new wallet: its rules, and (at the
// head) its identity. A wallet app's: its rules. A recovery: one waiting
// that puts in a signer the browser added.
export function handMet(step, w, r, had = new Set(), identity = true) {
  if (!r || !w) return false;
  const types = new Set((w.signers || []).map((x) => x && x.keyType));
  if (step === "new") return !!r.policy && types.has(6) && identity;
  if (step === "protect") return !!r.policy && types.has(1);
  if (step === "lost") {
    const p = r.pending;
    if (!p || p.kind !== "recovery" || !p.policy) return false;
    const added = (w.signers || []).map((x) => lc(x && x.keyAddress)).filter((k) => k && !had.has(k));
    try { return R.rolesOf(p.policy).everyday.some((m) => added.includes(lc(m.address))); } catch (_) { return false; }
  }
  return false;
}
// The window following the step it handed to the browser: the node's record
// of this computer's wallets (GET /api/v1/session `wallets`, which the
// browser's page writes, wallet-api.js saveMemory) every 3 seconds, then
// each wallet the browser added or changed, at the head, until a block has
// the step's change. Then the window shows that wallet, and reads it final
// for the done line's detail. `dirty`: the page is drawn again.
export const HAND_EVERY_MS = 3000;
function handReads(S, get, dirty) {
  const D = st(S).handDone;
  if (D && D.final === false) {
    get(`wlhandf:${D.address}`, `${API.WALLETS}/${D.address}`, 5000, (v) => { if (handMet(D.step, D.record, (v && v.data) || null, D.had)) { D.final = true; dirty(); } }, () => {});
  }
  const H = st(S).hand;
  if (!H) return;
  if (!H.late && now() - H.pressedMs >= LINK_MS) { H.late = true; dirty(); }
  get("wlhand", "/api/v1/session", HAND_EVERY_MS, (v) => {
    if (st(S).hand !== H || !v || !v.wallets || !Array.isArray(v.wallets.wallets)) return;
    H.list = v.wallets.wallets;
    // a wallet found is on the chain already: done once the node has it
    if (H.step === "find" && changedWallets(H).length) handDone(S, H, changedWallets(H)[0], null, dirty);
  }, () => {});
  if (H.step === "find") return;
  for (const w of changedWallets(H)) {
    const a = lc(w.address);
    const look = () => {
      if (st(S).hand !== H) return;
      const r = H.heads[a];
      if (handMet(H.step, w, r, H.before.get(a) || new Set(), H.step !== "new" || H.ids[a] === true)) handDone(S, H, w, r, dirty);
    };
    get(`wlhandh:${a}`, `${API.WALLETS}/${a}?at=head`, HAND_EVERY_MS, (v) => { H.heads[a] = (v && v.data) || null; look(); }, () => {});
    if (H.step === "new") get(`wlhandi:${a}`, `${API.ID_API}/identities/by-wallet/${a}?at=head`, HAND_EVERY_MS, (v) => { H.ids[a] = !!(v && v.data && v.data.principalId); look(); }, () => {});
  }
}
// The step done: the node's record (as the browser left it) joins this
// window's, its wallet first so the Wallet page shows it, with the line
// that says so; a recovery is recorded as this computer's own, so the page
// offers no Stop for it.
function handDone(S, H, w, r, dirty) {
  const a = lc(w.address);
  st(S).hand = null;
  if (S.session) S.session.wallets = { wallets: H.list };
  let mem = API.mergeMemory(st(S).mem, { wallets: H.list });
  const p = H.step === "lost" && r ? r.pending : null;
  if (p) {
    const m = API.walletOf(mem, a);
    mem = API.upsertWallet(mem, { ...m, activity: [{ kind: "recovery", by: "your recovery code", what: "this computer replaces your old one", at: Number(p.appliesAtMs), ...(p.txId ? { txId: p.txId } : {}), state: "in" }, ...(m.activity || [])] });
  }
  const list = mem.wallets || [];
  st(S).mem = { ...mem, wallets: [...list.filter((x) => lc(x.address) === a), ...list.filter((x) => lc(x.address) !== a)] };
  st(S).flow.su = null;
  st(S).flow.lost = null;
  st(S).flow.protect = null;
  const words = p ? W.HAND.doneLost(W.when(Number(p.appliesAtMs))) : W.HAND.done[H.step];
  st(S).handDone = { step: H.step, address: a, record: w, had: H.before.get(a) || new Set(), words, final: H.step === "find" ? null : false };
  if (S.path !== "/wallet") {
    if (globalThis.history && typeof history.replaceState === "function") history.replaceState(null, "", "/wallet");
    S.path = "/wallet";
  }
  dirty();
}
// The done line: in a block, with "final" on hover once it is.
function doneLine(S) {
  const D = st(S).handDone;
  if (!D) return null;
  return h("p.statehead.wldone", { role: "status", title: D.final === null ? null : D.final ? W.HAND.final : W.HAND.inBlock }, icon("checkc", "g"), h("span", D.words));
}
// A browser open at 127.0.0.1, which Windows Hello and Touch ID refuse as
// this page's site: this tab goes on at localhost through a one-time link
// pasted into its address bar. (Followed from this page, the node would
// refuse it as a link from another site: routes.rs login.)
function hereCard(S, A, path) {
  const [next, hash] = splitHash(path);
  const shown = st(S).hereUrl && st(S).hereUrl.next === path ? st(S).hereUrl.url : null;
  return h("div.card.mt16.wlhere", h("p.small.m0", W.HAND.here(pf())),
    mayLink(S) ? h("div.btns.mt12", btn(W.HAND.hereCopy, { icon: "copy", on: async () => {
      let url = null;
      try { const r = await postJson("/api/v1/session/login-url", { next, local: true }); url = r && r.url ? atLocalhost(r.url) + hash : null; } catch (_) { url = null; }
      if (!url) return A.flash(W.HAND.linkFailed, true);
      if (await copyText(url)) { st(S).hereUrl = null; return A.flash(W.HAND.hereCopied); }
      st(S).hereUrl = { next: path, url };
      A.flash(W.HAND.hereNoCopy, true);
    } })) : h("p.small.mt8", W.HAND.noLink),
    shown ? h("input.input.linkin.mt8", { type: "text", readonly: "", value: shown, onfocus: (e) => e.currentTarget.select() }) : null);
}

// ---------------------------------------------------------------- sign-up (Part C 1.1)
// The sign-up's state, made under the identity the switch picks then
// (`who`): what the sign-up keeps goes to that identity, even where the
// switch picks another while it waits (memOfFlow, keepOfFlow).
function su(S) { const F = st(S).flow; if (!F.su) F.su = { step: 1, handle: "", who: API.whose(S) || undefined }; return F.su; }
// The memory of the identity a flow began under (`who`; undefined: a flow
// with no identity bound reads the pages' own), and keeping it: saved to
// that identity, and the pages' state too while they still show it.
const memOfFlow = (S, who) => (who === undefined || who === API.whose(S) ? st(S).mem : API.memoryOf(S, who));
async function keepOfFlow(S, who, mem) {
  if (who === undefined || who === API.whose(S)) st(S).mem = mem;
  await API.saveMemory(S, who === undefined ? mem : { ...mem, owner: who });
}
function signupPage(S, A) {
  const F = su(S), P = pf();
  const kids = [];
  // A wallet made on this computer before, found with one approval: in the
  // app's window, the way to the browser; there, at /wallet/new#find
  // (handCard's link), the button that asks. The identity page's Lost
  // access? links to /wallet/new#find in the window too.
  const hashFind = !!(globalThis.location && location.hash === "#find");
  if (F.step === 1 && (inApp(S) ? (F.find === undefined ? hashFind : F.find) : hashFind)) {
    kids.push(...head(W.HAND.findHead, inApp(S) ? null : W.HAND.findLede(P)));
    kids.push(passkeyPlace(S, A, "/wallet/new#find", "find") || h("div.btns.mt20", btn(W.HAND.findButton, { icon: "key", on: () => findWallet(S, A) })));
    kids.push(h("p.cap.mt12", h("a", { href: "/wallet/new", "data-nav": inApp(S) ? null : "", onclick: (e) => { if (inApp(S)) { e.preventDefault(); F.find = false; A.rerender(); } } }, W.HAND.makeInstead)));
    return [msgLine(S), ...kids];
  }
  if (F.step === 1) {
    const resume = livePending(S), there = resume ? null : elsewherePending(S);
    kids.push(graphic({ nodes: [{ empty: true, name: "" }, { empty: true, name: "" }, { empty: true, name: "" }], balance: null }));
    kids.push(...head(W.SIGNUP.headline, W.SIGNUP.intro));
    kids.push(...helpCards(S, A));
    if (resume) kids.push(h("p.statehead", W.SIGNUP.resume(W.when(resume.startedMs).split(",")[0])));
    // one started in another window: said, and this window can still make its own
    else if (there) kids.push(h("p.cap", W.SIGNUP.elsewhere(W.when(there.startedMs).split(",")[0])));
    kids.push(passkeyPlace(S, A, "/wallet/new") || h("div.btns.mt20", resume ? btn(tr("Finish it"), { icon: "key", on: () => resumeSignup(S, A, resume) }) : btn(W.SIGNUP.start(P), { icon: "key", on: () => { F.step = 3; A.rerender(); } })));
    kids.push(h("p.cap.mt12", h("a", { href: "/wallet/protect", "data-nav": "" }, W.SIGNUP.metamask)));
    kids.push(h("p.cap.mt8", h("a", { href: "#", onclick: (e) => { e.preventDefault(); if (inApp(S)) { F.find = true; A.rerender(); } else findWallet(S, A); } }, tr("I made a wallet on this computer before"))));
    kids.push(h("p.cap.mt8", h("a", { href: "/wallet/lost", "data-nav": "" }, tr("Lost the computer your wallet was on? Get it back here"))));
    kids.push(h("p.cap.mt8", h("a", { href: "/wallet/help", "data-nav": "" }, tr("Help someone get their wallet back"))));
  } else if (F.step === 3) {
    if (!F.pkName) F.pkName = W.walletPasskeyName(now());
    kids.push(...head(tr("Save a passkey"), W.SIGNUP.save(P, null, F.pkName)));
    kids.push(passkeyPlace(S, A, "/wallet/new") || h("div.btns.mt20", btn(F.busy ? tr("Waiting for the passkey…") : W.SIGNUP.saveButton, { icon: "key", busy: F.busy, disabled: F.busy, on: () => savePasskey(S, A) })));
  } else if (F.step === 4) {
    if (!F.raw) F.raw = PK.newRecoveryRaw();
    const code = PK.recoveryCode(F.raw);
    kids.push(...head(W.SIGNUP.codeHeadline));
    kids.push(h("ul.wlbullets", W.SIGNUP.codeBullets.map((t) => h("li", t))));
    kids.push(h("div.wlcode", { "aria-label": tr("Your recovery code"), "data-nocopy": "" }, PK.recoveryShown(code).split(" ").map((g) => h("span.wlgroup", g))));
    if (F.freshCode) kids.push(h("p.small.mt16", { role: "note" }, W.FRESH_CODE));
    if (F.pk) kids.push(h("p.small.mt16", W.WRITE_ADDRESS), h("p.mono.small.mt4", W.groupedCase(F.pk.keyAddress)));
    kids.push(h("p.small.mt16", W.NEVER_ASKS));
    kids.push(h("div.btns.mt20", btn(W.SIGNUP.print, { cls: "btn-ghost", icon: "out", on: printSheet }), btn(W.SIGNUP.written, { on: () => { F.step = 5; A.rerender(); } })));
    kids.push(recoverySheet(code, null, F.pk && F.pk.keyAddress));
  } else if (F.step === 5) {
    // rules an earlier try set are on the chain, or sent again in a gap:
    // that try's code, typed back
    const earlier = F.mode === "identity" || F.mode === "resend";
    kids.push(...head(tr("Type your recovery code"), earlier ? W.SIGNUP.typeEarlier : W.SIGNUP.typeBack));
    if (F.mode === "resend") kids.push(h("p.small.mt8", W.SIGNUP.gapPaper(W.when(F.resend.until))));
    // The box is never filled in by the page, and the page keeps no copy of
    // what is typed: Next reads it, and every try clears it, so no copy of
    // the code is left in the page for anything else to read. A redraw keeps
    // the words being typed (app.js draw: holdState), not this page.
    const inp = codeBox("wlcode");
    inp.addEventListener("input", () => { if (F.typedBad) { F.typedBad = false; } });
    kids.push(inp, h("p.small.mt8", W.NEVER_ASKS));
    if (F.typedBad) kids.push(h("p.small.bad.mt8", { role: "alert" }, earlier ? W.CODE_NOT_THIS : W.SIGNUP.typedWrong));
    kids.push(h("div.btns.mt20", earlier ? null : btn(tr("Back to the code"), { cls: "btn-ghost", on: () => { inp.value = ""; F.step = 4; A.rerender(); } }), btn(tr("Next"), { arrow: true, on: () => typedBack(S, A, inp) })));
  } else if (F.step === 6) {
    kids.push(graphic({ nodes: [{ name: "This computer", caption: "pays every day" }, { name: "Recovery code", caption: "at home" }, { empty: true, name: "Add a recovery contact" }], balance: F.giftAmount || null }));
    kids.push(...(F.mode === "identity" ? head(W.SIGNUP.identityHead) : head(tr("Approve your wallet's rules"), W.SIGNUP.approve(R.DEFAULT_LIMIT))));
    kids.push(giftLine(S, A, F));
    if (F.fee && F.claim) kids.push(h("p.small.mt8", W.SIGNUP.feeTaken(F.fee)));
    else if (F.fee && F.giftAmount) kids.push(h("p.small.mt8", W.SIGNUP.fee(F.fee)));
    if (F.taking) kids.push(h("p.small.mt8", { role: "status" }, W.SIGNUP.taking));
    if (F.held) kids.push(h("p.small.mt8", { role: "status" }, W.SENT_WHEN_COVERED));
    kids.push(approveLine(P, null, W.SIGNUP.steps(signupSteps(F)), (F.pk && F.pk.userName) || API.passkeyNameOf(API.walletOf(st(S).mem, F.pk && F.pk.keyAddress) || {})));
    const open = signupOpens(F, S);
    // a refused draft has a next step: draft again, the code still in hand
    const again = !F.drafts && !F.drafting && !F.busy && !!F.code && !!st(S).msg && st(S).msg[0];
    kids.push(passkeyPlace(S, A, "/wallet/new") || h("div.btns.mt20", again ? btn(tr("Try again"), { cls: "btn-ghost", on: () => { say(S, A, false, null); draftSignup(S, A); } }) : null,
      btn(F.busy ? tr("Approving…") : tr("Approve"), { icon: "check", busy: F.busy, disabled: F.busy || !!F.held || (!open && !W.FLAGS.sponsoredFees), on: () => approveSignup(S, A) })));
    if (!open && !W.FLAGS.sponsoredFees) {
      const why = F.drafting ? null : F.claim ? W.SIGNUP.tooSmall : takeOf(F).ids.length ? null : W.SIGNUP.opensOnArrival;
      if (why) kids.push(h("p.cap.mt8", why));
    }
  } else {
    return homePage(S, A, current(S));
  }
  return [msgLine(S), ...kids.filter(Boolean)];
}
export const handleOk = isHandle;
// The passkey saved before the page closed, and a new code (Part C 1.1,
// failures), once the chain is read: rules an earlier try sent may have
// landed after the page lost track of them, and a new code would then
// never match the chain. No rules there, a new code as before (and no
// second identity where one exists); rules there, no new code
// (earlierRules).
async function resumeSignup(S, A, resume) {
  const F = su(S);
  const wl = API.walletOf(st(S).mem, resume.address) || {};
  const kept = (wl.signers || []).find((x) => x.keyType === 6);
  if (!kept) { st(S).mem = API.clearPending(st(S).mem); API.saveMemory(S, st(S).mem).catch(() => {}); return A.rerender(); }
  const chain = await signupOnChain(kept.keyAddress);
  // the switch picked another identity while the chain was read: the
  // sign-up stays with the one it began under, to finish there, and
  // nothing of it goes to the identity picked now
  if ((API.whose(S) || undefined) !== F.who) return;
  if (chain.rules === undefined || chain.identity === undefined) return say(S, A, true, W.SIGNUP.cantCheck);
  if (chain.rules) return earlierRules(S, A, wl, kept, chain);
  // an identity of that try still out: its rules again in a gap, else no
  // new code until it goes through or the node no longer has it
  const gap = signupGap(S, wl);
  if (gap) return resendRules(S, A, wl, gap);
  const out = (wl.activity || []).find((x) => x && x.kind === "identity" && identityOut(x));
  if (out) return say(S, A, false, outWords(out, now()));
  await goOn(S, resume.address);
  Object.assign(F, { pk: { ...API.passkeyOf(kept), keyAddress: kept.keyAddress }, handle: wl.handle || "", raw: null, step: 4, mode: null, identityHad: chain.identity || null, freshCode: true });
  askGift(S, A);
  A.rerender();
}
// What the chain already holds of wallet `a`'s sign-up: { rules (its
// policy in force, or null), identity (the principalId it is bound to, or
// null) }, each undefined where this validator didn't answer.
async function signupOnChain(a) {
  const [rules, identity] = await Promise.all([
    API.readWallet(a).then((r) => (r.known ? r.policy || null : r.failed ? undefined : null), () => undefined),
    getJson(`${API.ID_API}/identities/by-wallet/${lc(a)}?at=head`).then((r) => (r && r.data && r.data.principalId) || null, (e) => (e && e.status === 404 ? null : undefined)),
  ]);
  return { rules, identity };
}
// Rules on the chain for a sign-up this computer started. A read is only
// what the node says, so nothing is taken from it alone (the security
// review of 3 Dec):
// - the rules count only if they are exactly what this sign-up sends: this
//   computer's passkey as the everyday member, one recovery code, the
//   default limit, delay and solo stop (signupCodeOf). Anything else is
//   refused in plain words, with no new code and nothing saved;
// - a code this browser already holds for the wallet is never dropped or
//   replaced: one that differs from the rules' code stops it;
// - the rules' code is saved only once it is proven: the person types it
//   back (typedBack), or this browser recorded that very code itself.
// With the identity on the chain too and the code this browser's own, the
// sign-up is over; else the code is typed back, and the identity alone is
// made where it is missing.
async function earlierRules(S, A, wl, kept, chain) {
  const F = su(S);
  const c = signupCodeOf(chain.rules, kept.keyAddress);
  if (!c) return say(S, A, true, W.SIGNUP.notOurRules);
  const own = API.knownSigners(API.walletOf(API.ownMemory(), wl.address) || wl).filter((x) => x.keyType === 5).map((x) => lc(x.keyAddress));
  if (own.length && !own.includes(c)) return say(S, A, true, W.SIGNUP.codeMismatch);
  Object.assign(F, { pk: { ...API.passkeyOf(kept), keyAddress: kept.keyAddress }, handle: wl.handle || "", raw: null, mode: "identity", chainCode: c, chainIdentity: chain.identity || null, identityHad: chain.identity || null });
  if (chain.identity && own.includes(c)) return adoptEarlier(S, A, F, null);
  await goOn(S, wl.address);
  F.step = 5;
  say(S, A, false, W.SIGNUP.earlierRules);
  askGift(S, A);
}
// The code `policy` names when it is exactly the rules a sign-up of the
// passkey at `pk` sends (R.twoSignerPolicy at the default limit, delay and
// solo stop, wallet.js rulesCanon); else null.
export function signupCodeOf(policy, pk) {
  if (!policy || !Array.isArray(policy.members) || !Array.isArray(policy.nodes)) return null;
  let roles;
  try { roles = R.rolesOf(policy); } catch (_) { return null; }
  if (roles.backup.length !== 1 || roles.everyday.length !== 1 || roles.helper.length || roles.other.length) return null;
  if (lc(roles.everyday[0].address) !== lc(pk)) return null;
  const c = lc(roles.backup[0].address);
  let want;
  try { want = R.twoSignerPolicy([lc(pk)], c); } catch (_) { return null; }
  return rulesCanon(want) === rulesCanon(policy) ? c : null;
}
// The earlier try's rules, their code proven (`signer`, typed back; null
// when this browser recorded that code itself): this browser's record keeps
// every signer it had and adds the code if new, takes the sign-up's own
// default rules and puts its records of them in a block. With the identity
// on the chain the sign-up is over; else the identity alone is drafted,
// co-signed by `signer`.
async function adoptEarlier(S, A, F, signer) {
  const wl = API.walletOf(memOfFlow(S, F.who), F.pk.keyAddress) || {};
  const c = F.chainCode;
  const has = (wl.signers || []).some((x) => x.keyType === 5 && lc(x.keyAddress) === c);
  const done = (x) => ((x.kind === "rules" || (x.kind === "identity" && F.chainIdentity)) && x.state && x.state !== "in" ? { ...x, state: "in" } : x);
  let mem = API.upsertWallet(memOfFlow(S, F.who), {
    ...withRules(wl, { limit: R.DEFAULT_LIMIT, days: R.DEFAULT_RECOVERY_DAYS, solo: 0, kind: null }, now()),
    signers: has ? wl.signers : [...(wl.signers || []), { keyType: 5, keyAddress: c, label: "Recovery code" }],
    activity: (wl.activity || []).map(done),
    ...(F.chainIdentity ? { identity: F.chainIdentity } : {}),
  });
  if (F.chainIdentity) {
    if (signer) signer.code.forget();
    mem = API.clearPending(mem);
    await keepOfFlow(S, F.who, mem);
    forgetShown(F);
    st(S).flow.su = null;
    st(S).msg = null;
    return A.go("/wallet");
  }
  await keepOfFlow(S, F.who, mem);
  F.code = signer;
  F.typedBad = false;
  F.step = 6;
  draftSignup(S, A);
  A.rerender();
}
// What the one approval signs, in words: the claim, the rules and the
// identity, as this sign-up has them.
const signupSteps = (F) => [
  F.claim ? "taking in the money sent to you" : null,
  F.mode === "identity" ? null : "your wallet's rules",
  F.identityHad ? null : "your identity",
].filter(Boolean);
// Where a wallet made here goes in the list: first, as openRemembered puts
// a wallet first, so the Wallet pages are its own; but never in place of a
// wallet this browser holds a signer of (one it made or found here), which
// stays first while the new one's sign-up is unfinished: its home says so
// (otherSignup) and links to the sign-up. One only the node's record names
// gives the place up.
function placeMade(mem, address) {
  const list = mem.wallets || [];
  const i = list.findIndex((x) => x && lc(x.address) === lc(address));
  if (i <= 0 || API.knownSigners(list[0]).length) return mem;
  return { ...mem, wallets: [list[i], ...list.slice(0, i), ...list.slice(i + 1)] };
}
async function savePasskey(S, A) {
  const F = su(S);
  F.busy = true; say(S, A, false, null);
  try {
    F.pk = await PK.createPasskey({ handle: "wallet", userName: F.pkName || W.walletPasskeyName(now()) });
  } catch (e) {
    F.busy = false;
    return say(S, A, true, e.kind === "cancelled" ? W.SIGNUP.cancelledSave : e.kind === "unsupported" ? W.SIGNUP.noPasskeys : PK.BROWSER_WORDS);
  }
  F.busy = false;
  // Remembered at once: a page closed before the approval finds it again.
  const mem = placeMade(API.upsertWallet(memOfFlow(S, F.who), { address: F.pk.keyAddress, handle: null, signers: [API.keepPasskey(F.pk, "This computer")], startedMs: now(), activity: [] }), F.pk.keyAddress);
  await keepOfFlow(S, F.who, API.setPending(mem, F.pk.keyAddress, now()));
  F.step = 4;
  askGift(S, A);
  A.rerender();
}
// The first $fake6529 (B10): the node has no drip, and the app never calls
// 6529.io's ("drip button: sentence only"), so the page
// says where it comes from and waits for the balance on its own node.
function askGift(S, A) {
  const F = su(S);
  F.gift = "none";
  if (!F.watching) watchBalance(S, A);
  A.rerender();
}
// What the sign-up waits for, every 3 seconds while it is open: the money
// that arrived (the account's spendable) and, from rule version 11, the
// money waiting for this wallet because it hasn't signed anything yet
// (wallet-api.js readWaiting), which the one approval takes in first.
// After its first minute the sign-up looks every 15 seconds. A sign-up that
// is over or left drops the code it showed (F.raw).
function watchBalance(S, A) {
  const F = su(S);
  F.watching = true;
  const from = now();
  const every = () => (now() - from < 60_000 ? 3000 : 15_000);
  const again = (ms) => { const t = setTimeout(tick, ms); if (t && typeof t.unref === "function") t.unref(); };
  const tick = () => signupLook(S, A, F).then((open) => { if (open) again(every()); else forgetShown(F); }, () => again(every()));
  tick();
}
const forgetShown = (F) => { if (F && F.raw instanceof Uint8Array) F.raw.fill(0); };
// One look for sign-up `F`; false once the sign-up is over. When what the
// drafts would take in changes, they are drafted again (not while an
// approval is under way).
export async function signupLook(S, A, F = su(S)) {
  const open = () => st(S).flow.su === F && !!F.pk;
  if (!open()) return false;
  const a = lc(F.pk.keyAddress);
  const [acct, wait] = await Promise.all([getJson(`/api/v1/chain/account/${a}`).catch(() => null), API.readWaiting(a)]);
  if (!open()) return false;
  const was = [F.giftAmount, takeOf(F).key];
  if (acct && acct.spendable && acct.spendable !== "0") F.giftAmount = acct.spendable;
  if (wait !== undefined) F.waiting = wait;
  const key = takeOf(F).key;
  if (F.held && F.giftAmount && BigInt(F.giftAmount) >= signupNeed(S, F, F.held.ds)) resendHeld(S, A, F);
  if (was[0] !== F.giftAmount || was[1] !== key) {
    if (F.step === 6 && F.code && !F.busy && key !== F.draftKey) draftSignup(S, A);
    A.rerender();
  }
  return true;
}
// What the sign-up's claim would take in: the money waiting for this
// wallet (soonest to go back first, at most a claim's 16) less what a claim
// this page sent already took.
const takeOf = (F) => API.claimPick(F.waiting && typeof F.waiting === "object" ? F.waiting.items : [], F.taken || []);
// Approve opens once the drafts are ready and paid for: by the money that
// arrived, or, with a claim, by what it takes in and what arrived, which
// cover all three fee limits (the claim's comes out of what it takes in).
function signupOpens(F, S = null) {
  if (F.drafting || !F.drafts) return false;
  const need = signupNeed(S, F, F.drafts);
  if (!F.claim) return BigInt(F.giftAmount || 0) >= need;
  return BigInt(F.claim.total) + BigInt(F.giftAmount || 0) >= need;
}
// What drafts `ds` of the sign-up hold back when the chain admits them
// (wallet-api.js reservationOf at GET /chain's base fees): the claim one
// signature, the rules and the identity two each.
function signupNeed(S, F, ds) {
  const fees = S && S.chain ? S.chain.fees : null;
  return ds.reduce((a, d) => a + API.reservationOf(d, fees, F.claim && d === F.claim.draft ? 1 : 2), 0n);
}
function giftLine(S, A, F) {
  const take = takeOf(F);
  // drafted and not yet covered, with nothing waiting to take in: the
  // address card, with what it needs and who can send it
  if (F.pk && F.drafts && !F.drafting && !F.claim && !take.ids.length && !signupOpens(F, S) && !W.FLAGS.sponsoredFees) {
    const need = signupNeed(S, F, F.drafts);
    return h("div.card.mt16", h("p.small.m0", { role: "status" }, F.giftAmount ? W.needFirst(need) : W.WAITING_FIRST),
      F.giftAmount ? h("p.small.mt8", tr`${W.num(F.giftAmount)} ${W.CUR} arrived.`) : h("p.small.mt8", W.needFirst(need)),
      h("p.small.mt8", W.ANYONE_SENDS), h("p.mono.small.mt8", W.groupedCase(F.pk.keyAddress)), h("p.cap.mt4", W.WRONG_NETWORK),
      (() => { try { return qrCode(lc(F.pk.keyAddress), 3, tr("This wallet's address")); } catch (_) { return null; } })(),
      h("div.btns.mt8", btn(tr("Send from your wallet app"), { cls: "btn-ghost btn-sm", href: `/transactions/send?to=${lc(F.pk.keyAddress)}` })));
  }
  if (take.ids.length || F.giftAmount) {
    return h("div", take.ids.length ? h("p.small.mt12", W.SIGNUP.waiting(take.total, take.soonest)) : null,
      F.giftAmount ? h("p.small.mt12", tr`${W.num(F.giftAmount)} ${W.CUR} arrived.`) : null);
  }
  if (F.pk && !W.FLAGS.sponsoredFees) {
    return h("div.card.mt16", h("p.small.m0", W.FIRST_FEE), h("p.mono.small.mt8", W.groupedCase(F.pk.keyAddress)), h("p.cap.mt4", W.WRONG_NETWORK),
      (() => { try { return qrCode(lc(F.pk.keyAddress), 3, tr("This wallet's address")); } catch (_) { return null; } })(),
      h("div.btns.mt8", btn(tr("Send from your wallet app"), { cls: "btn-ghost btn-sm", href: `/transactions/send?to=${lc(F.pk.keyAddress)}` })));
  }
  return null;
}
// Next on the type-back screen: the box `inp` is read once and cleared,
// right or wrong. A match leaves only the code's signer (its key in
// passkey.js's closure, forgotten once the sign-up is sent); the typed
// text and its bytes are not kept.
function typedBack(S, A, inp) {
  const F = su(S);
  const typed = inp ? inp.value : "";
  if (inp) inp.value = "";
  let raw;
  try { raw = PK.parseRecoveryCode(typed); } catch (_) { F.typedBad = true; return A.rerender(); }
  // the code this page showed; or, with rules an earlier try set on the
  // chain, the code those rules name: proven only now, and only then saved
  // (adoptEarlier); a wrong one saves nothing
  const signer = API.codeSigner(raw);
  const same = F.mode === "identity" ? !!F.chainCode && lc(signer.keyAddress) === F.chainCode
    : F.mode === "resend" ? !!F.resend && lc(signer.keyAddress) === F.resend.code : raw.every((x, i) => x === F.raw[i]);
  raw.fill(0);
  if (!same) { signer.code.forget(); F.typedBad = true; return A.rerender(); }
  if (F.mode === "identity") return adoptEarlier(S, A, F, signer);
  F.code = signer;
  F.typedBad = false;
  F.step = 6;
  draftSignup(S, A);
  A.rerender();
}
// The three sign-up transactions, drafted before the one approval (B5
// "Batches"): the rules first, then the identity and the at-name, all on lane
// 0 with their nonces given, the code signing the rules as a new signer and
// the other two as a co-signer.
// Two transactions (1 Dec): the rules, then the identity.
// From rule version 8 the identity starts without a name. Even when a
// Rule 21 test name is available the holder chooses it separately.
// Sign-up never sends a HANDLE_CLAIM.
// From rule version 11, money sent to the wallet before it signed anything
// waits for it (`take`, the IDs of what waits): then the sign-up is three
// transactions, the claim first. Its fee comes out of what it takes in, and
// the rules and the identity are paid from what it took in (chain-exec
// fees.rs payer_of). All three go in the passkey's one approval; the code
// signs the rules and the identity only. The claim's body is this page's
// own (wallet-api.js claimBody); only its IDs come from the node's read.
// A sign-up that finishes what an earlier try left (resumeSignup) leaves
// out what the chain already has: the rules (`rules` false) or the
// identity (`identity` false); the batch is what is left.
export function signupPlan({ pk, code, policy, take = [], rules: withRules = true, identity: withIdentity = true }) {
  const P = { keyType: 6, keyAddress: pk.keyAddress, rpId: pk.rpId, passkey: pk };
  const batch = (take.length ? 1 : 0) + (withRules ? 1 : 0) + (withIdentity ? 1 : 0);
  const rules = (nonce) => ({ req: API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: pk.keyAddress, signer: P, newSigners: [code], lane: API.LANE.EVERYDAY, nonce, batch, body: policy }), plan: { signer: P, newSigners: [code] } });
  return {
    batch,
    claim: take.length ? { req: API.draftRequest({ op: API.OP.PENDING_CLAIM, wallet: pk.keyAddress, signer: P, lane: API.LANE.EVERYDAY, batch, body: API.claimBody(take) }), plan: { signer: P } } : null,
    rules: withRules ? rules(undefined) : null,
    rulesAt: withRules ? rules : null,
    identity: withIdentity ? (nonce) => ({ req: API.draftRequest({ op: API.OP.IDENTITY_CREATE, wallet: pk.keyAddress, signer: P, cosigners: [code], lane: API.LANE.EVERYDAY, nonce, batch, body: { legacyId: null, handle: "", profileDocCid: "0x" } }), plan: { signer: P, cosigners: [code] } }) : null,
  };
}
// Drafts the sign-up as things stand: a claim of what waits (if anything
// does), then the rules and the identity, each at the next number. A newer
// drafting replaces an older one still under way.
async function draftSignup(S, A) {
  const F = su(S);
  const code = F.code;
  if (!code) return;
  // what the chain already has is left out: rules an earlier try set
  // (mode "identity"), an identity it made (identityHad)
  const withRules = F.mode !== "identity", withIdentity = !F.identityHad;
  // a resend: the first try's own body and number, nothing taken in first,
  // so the rules take exactly the place the identity waits behind
  const resend = F.mode === "resend" ? F.resend : null;
  const policy = resend ? resend.policy : withRules ? R.twoSignerPolicy([F.pk.keyAddress], code.keyAddress) : null;
  const take = withRules && !resend ? takeOf(F) : API.claimPick([]);
  const plan = signupPlan({ pk: F.pk, code, policy, take: take.ids, rules: withRules, identity: withIdentity });
  const gen = (F.gen || 0) + 1;
  Object.assign(F, { gen, drafting: true, draftKey: take.key, drafts: null, plans: null, claim: null });
  try {
    const ds = [], pls = [];
    // each after the one before it, the first at the node's next number
    let next;
    const after = (d) => (BigInt(d.typedData.message.header.nonce) + 1n).toString();
    if (plan.claim) {
      const d0 = await draftFor(S, plan.claim.req);
      ds.push(d0);
      pls.push(plan.claim.plan);
      next = after(d0);
    }
    let d1 = null, d2 = null;
    if (withRules) {
      const rules = resend ? plan.rulesAt(resend.nonce) : next === undefined ? plan.rules : plan.rulesAt(next);
      d1 = await draftFor(S, rules.req);
      ds.push(d1);
      pls.push(rules.plan);
      next = after(d1);
    }
    if (withIdentity) {
      const i2 = plan.identity(next);
      d2 = await draftFor(S, i2.req);
      ds.push(d2);
      pls.push(i2.plan);
    }
    if (F.gen !== gen) return;
    Object.assign(F, {
      drafts: ds, plans: pls, rulesDraft: d1, identityDraft: d2, identity: d2 ? objectId(d2.txId, 0, 0x0101) : F.identityHad, policy,
      claim: plan.claim ? { ids: take.ids, total: take.total, key: take.key, draft: ds[0] } : null,
      // the fee shown: the signed fee limits, never the node's own figures
      fee: ds.reduce((a, d) => a + API.maxFeeOf(d), 0n).toString(),
    });
  } catch (e) {
    if (F.gen === gen) say(S, A, true, API.refusalWords(e));
  } finally {
    if (F.gen === gen) F.drafting = false;
  }
  A.rerender();
}
// Back to the type-back screen after a try that didn't go through: the
// code's key is forgotten, so a new try types it again and drafts again.
function signupAgain(S, A, F, words, detail = null) {
  if (F.code) F.code.code.forget();
  Object.assign(F, { step: 5, code: null, drafts: null, plans: null, claim: null, draftKey: null, busy: false, taking: false });
  say(S, A, true, words, detail);
}
// The one approval: every draft signed, or none sent. With a claim, the
// claim goes first and the rest only once it is in a block, so no
// validator sees the rules before the money that pays for them.
async function approveSignup(S, A) {
  const F = su(S);
  if (!F.drafts || F.drafting) return say(S, A, true, tr("Your wallet's rules aren't ready yet. Wait a moment, then approve."));
  if (F.held) return;
  // no prompt before the wallet covers what the chain would hold back
  if (!signupOpens(F, S) && !W.FLAGS.sponsoredFees) return say(S, A, true, F.claim ? W.SIGNUP.tooSmall : W.needFirst(signupNeed(S, F, F.drafts)));
  const ds = F.drafts, pls = F.plans, claim = F.claim;
  F.busy = true; say(S, A, false, null);
  let sigs;
  try {
    sigs = await API.approveDrafts(ds, pls);
  } catch (e) {
    F.busy = false;
    return say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
  if (!API.signedWhole(pls, sigs)) return signupAgain(S, A, F, W.SIGNUP.notWhole);
  let out;
  if (claim) {
    const [c] = await API.submitAll([ds[0]], [sigs[0]]);
    if (!c.ok && !c.lost) return signupAgain(S, A, F, API.refusalWords(c.error), API.refusalDetail(c.error));
    F.taking = true;
    A.rerender();
    const landed = await API.waitInBlock(ds[0].txId);
    F.taking = false;
    if (landed.state !== "in") return signupAgain(S, A, F, W.SIGNUP.takeFailed, landed.status && landed.status.result ? `${landed.status.result.code} ${landed.status.result.name || ""}`.trim() : landed.state);
    // taken in: a later try (or the home page) doesn't take these again
    F.taken = [...(F.taken || []), ...claim.ids];
    // What the node said waited may have been more than what came in: the
    // rules and the identity go only when what is now spendable covers
    // their signed fee limits. A node that doesn't answer leaves it to the
    // chain, which refuses an uncovered one before charging it.
    const acct = await getJson(`/api/v1/chain/account/${lc(F.pk.keyAddress)}`).catch(() => null);
    const need = signupNeed(S, F, ds.slice(1));
    if (acct && /^\d+$/.test(String(acct.spendable)) && BigInt(acct.spendable) < need) return signupAgain(S, A, F, W.SIGNUP.halfDone, `${acct.spendable} < ${need}`);
    out = await sendRest(S, A, F, ds.slice(1), sigs.slice(1));
  } else {
    // what the chain would hold back, against a fresh read: short, the
    // signed pair is kept and goes once a look sees enough. A node that
    // doesn't answer leaves it to the chain, which refuses an uncovered one
    // before charging it.
    const acct = await getJson(`/api/v1/chain/account/${lc(F.pk.keyAddress)}`).catch(() => null);
    const need = signupNeed(S, F, ds);
    if (acct && /^\d+$/.test(String(acct.spendable)) && BigInt(acct.spendable) < need) {
      Object.assign(F, { held: { ds, sigs }, busy: false });
      return say(S, A, true, W.needFirst(need));
    }
    out = await sendRest(S, A, F, ds, sigs);
  }
  if (out === "held") return;
  const ok = out.every((x) => x.ok || x.lost);
  if (!ok) {
    const bad = out.find((x) => !x.ok);
    return signupAgain(S, A, F, claim ? W.SIGNUP.halfDone : bad.words || API.refusalWords(bad.error), bad.error ? API.refusalDetail(bad.error) : bad.detail || null);
  }
  signupSent(S, A, F, ds, { ds, sigs });
}
// The rules and the identity after the claim (or alone), back to back:
// the pool takes the identity after the rules' lower number. A rules
// refusal because the wallet can't yet cover its fee (0x0305) keeps the
// signed pair and the code (`F.held`): the same signed rules go once a look
// sees enough (no second approval, no code typed again). Returns
// submitAll's list, or "held".
async function sendRest(S, A, F, ds, sigs) {
  const out = [];
  for (let i = 0; i < ds.length; i++) {
    const [r] = await API.submitAll([ds[i]], [sigs[i]]);
    out.push(r);
    if (!r.ok && !r.lost) {
      if (i === 0 && ds[i] === F.rulesDraft && API.feeUncovered(r.error)) {
        Object.assign(F, { held: { ds, sigs }, busy: false });
        say(S, A, true, API.refusalWords(r.error));
        return "held";
      }
      return out;
    }
  }
  return out;
}
// The kept signed pair, sent once the wallet covers what it holds back;
// a pair whose window ran out goes back to the code, as a refused try does.
async function resendHeld(S, A, F) {
  const H = F.held;
  if (!H || F.busy) return;
  const end = BigInt(H.ds[0].typedData.message.header.expiresAt);
  if (end <= BigInt(nodeMs(S))) { F.held = null; return signupAgain(S, A, F, W.SIGNUP.halfDone, "the approval's window ended"); }
  F.held = null;
  F.busy = true;
  say(S, A, false, null);
  const out = await sendRest(S, A, F, H.ds, H.sigs);
  if (out === "held") return A.rerender();
  const ok = out.every((x) => x.ok || x.lost);
  if (!ok) {
    const bad = out.find((x) => !x.ok);
    return signupAgain(S, A, F, F.claim ? W.SIGNUP.halfDone : bad.words || API.refusalWords(bad.error), bad.error ? API.refusalDetail(bad.error) : bad.detail || null);
  }
  signupSent(S, A, F, F.drafts, H);
}
// The sign-up's records once its transactions are sent: the code dropped,
// the records written, the wallet shown. `signed`: the drafts sent and their
// signatures, in the same order ({ ds, sigs }), so the rules' own
// signatures are kept with their record (to send them again as they are).
async function signupSent(S, A, F, ds, signed) {
  const claim = F.claim;
  F.code.code.forget();
  forgetShown(F);
  F.busy = false;
  const kept = memOfFlow(S, F.who);
  const wl = API.walletOf(kept, F.pk.keyAddress) || {};
  // the rules and the identity are sent, and done only once a block has
  // each (walletReads, confirmed); the claim is in a block already. An
  // earlier try's records of either, not in a block, give way to these.
  const hdOf = (d) => d.typedData.message.header;
  const ri = F.rulesDraft && signed ? signed.ds.indexOf(F.rulesDraft) : -1;
  const sigs = signed ? signed.sigs : [];
  const fresh = [
    F.identityDraft ? sentRec({ kind: "identity", handle: null, txId: F.identityDraft.txId, at: now(), nonce: String(hdOf(F.identityDraft).nonce), until: Number(hdOf(F.identityDraft).expiresAt) }) : null,
    F.rulesDraft ? sentRec({ kind: "rules", limit: R.DEFAULT_LIMIT.toString(), txId: F.rulesDraft.txId, at: now(), nonce: String(hdOf(F.rulesDraft).nonce), until: Number(hdOf(F.rulesDraft).expiresAt),
      unsigned: F.rulesDraft.unsigned, signatures: sigs[ri], template: { policy: F.policy, code: lc(F.code.keyAddress), nonce: String(hdOf(F.rulesDraft).nonce) } }) : null,
    claim ? { kind: "taken", amount: claim.total, txId: ds[0].txId, at: now(), state: "in", sentAt: now() } : null,
  ].filter(Boolean);
  const older = (wl.activity || []).filter((x) => !((x.kind === "rules" && F.rulesDraft) || (x.kind === "identity" && F.identityDraft)) || x.state === "in");
  const mem = placeMade(API.upsertWallet(kept, {
    ...(F.rulesDraft ? withRules(wl, { limit: R.DEFAULT_LIMIT, days: R.DEFAULT_RECOVERY_DAYS, solo: 0, kind: null }, now()) : wl), address: F.pk.keyAddress, handle: null, identity: F.identity, codeCheckedMs: now(),
    signers: [API.keepPasskey(F.pk, "This computer"), { keyType: 5, keyAddress: F.code.keyAddress, label: "Recovery code" }],
    activity: [...fresh, ...older].slice(0, 50),
  }), F.pk.keyAddress);
  Object.assign(mem, API.clearPending({ ...mem, pending: mem.pending || { address: F.pk.keyAddress } }));
  await keepOfFlow(S, F.who, mem);
  st(S).flow.su = null;
  A.go("/wallet");
}
// The one-page recovery sheet: a block only print shows (app.css at-media
// print), printed from this page, so the code never leaves it.
export function recoverySheet(code, handle, address, passkey = true) {
  return h("section.wlprint", { "aria-hidden": "true" }, h("h1", tr("Your 6529 recovery code")), h("p.wlprintcode", PK.recoveryShown(code)),
    handle ? h("p", `For @${displayHandle(handle)}'s 6529 wallet.`) : null,
    address ? h("div.wlprintaddr", h("p", W.SHEET_ADDRESS), h("p.wlprintcode", W.groupedCase(address)),
      (() => { try { return qrCode(checksummed(lc(address)), 3, tr("This wallet's address")); } catch (_) { return null; } })(),
      passkey ? h("p", W.WRONG_NETWORK) : null) : null,
    W.SIGNUP.codeBullets.map((t) => h("p", t)), h("p", tr("Keep this sheet at home, away from your computer and your phone.")));
}
function printSheet() { try { window.print(); } catch (_) { /* no printer here: the code is on the screen to write down */ } }
// The page forgot its wallet (the app's window keeps no storage): one
// approval finds the passkey again, kept when the chain knows its address.
async function findWallet(S, A) {
  const who = API.whose(S) || undefined;
  let cands;
  try { cands = await PK.findPasskey(); } catch (e) { return say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e)); }
  for (const c of cands) {
    const r = await API.readWallet(c.keyAddress);
    if (r.known || (r.balance && r.balance !== "0")) {
      const mem = API.upsertWallet(memOfFlow(S, who), { address: c.keyAddress, signers: [API.keepPasskey(c, "This computer")], activity: [] });
      await keepOfFlow(S, who, mem);
      return A.go("/wallet");
    }
  }
  say(S, A, true, tr("No 6529 wallet uses that passkey yet. Make a new wallet instead."));
}

// ---------------------------------------------------------------- the graphic (Part C 2)
// The wallet in the middle; around it one node per signer by its real name;
// a ring on the everyday node for the limit; a padlock when locked; a
// dashed node for an empty place.
export function graphic({ nodes, balance, ringWords = null, locked = false }) {
  const W0 = 360, H0 = 250, cx = 180, cy = 118, rad = 92;
  const kids = [s("circle", { class: "wlcore", cx, cy, r: 46 }), s("text", { class: "wlbal", x: cx, y: cy - 2, "text-anchor": "middle" }, balance === null || balance === undefined ? "" : lineOnce(() => W.num(balance), () => "–")),
    s("text", { class: "wlcur", x: cx, y: cy + 16, "text-anchor": "middle" }, balance === null || balance === undefined ? "Your wallet" : W.CUR)];
  nodes.forEach((n, i) => {
    const a = -Math.PI / 2 + (i * 2 * Math.PI) / Math.max(3, nodes.length);
    const x = cx + rad * Math.cos(a) * 1.35, y = cy + rad * Math.sin(a);
    kids.push(s("line", { class: "wllink" + (n.empty ? " wlempty" : ""), x1: cx + 46 * Math.cos(a), y1: cy + 46 * Math.sin(a), x2: x - 24 * Math.cos(a), y2: y - 24 * Math.sin(a) }));
    kids.push(s("circle", { class: "wlnode" + (n.empty ? " wlempty" : "") + (n.locked ? " wllocked" : ""), cx: x, cy: y, r: 24 }));
    if (n.ring) {
      const f = Number((BigInt(n.ring.left) * 1000n) / BigInt(n.ring.limit)) / 1000;
      const end = -Math.PI / 2 + f * 2 * Math.PI, r0 = 29;
      const large = f > 0.5 ? 1 : 0;
      if (f >= 0.999) kids.push(s("circle", { class: "wlring", cx: x, cy: y, r: r0 }));
      else if (f > 0) kids.push(s("path", { class: "wlring", d: `M ${x} ${y - r0} A ${r0} ${r0} 0 ${large} 1 ${x + r0 * Math.cos(end)} ${y + r0 * Math.sin(end)}` }));
    }
    if (n.locked) kids.push(s("text", { class: "wllock", x, y: y + 4, "text-anchor": "middle" }, "Locked"));
    kids.push(s("text", { class: "wlname", x, y: y + 42, "text-anchor": "middle" }, n.name));
    if (n.caption) kids.push(s("text", { class: "wlcap", x, y: y + 57, "text-anchor": "middle" }, n.caption));
  });
  return h("figure.wlgraphic", s("svg", { viewBox: `0 0 ${W0} ${H0}`, role: "img", "aria-label": nodes.filter((n) => !n.empty).map((n) => `${n.name}: ${n.caption || ""}`).join("; ") + (locked ? "; locked" : "") }, kids),
    ringWords ? h("figcaption.small", ringWords) : null);
}

// ---------------------------------------------------------------- home (Part C 2)
function homePage(S, A, w) {
  const r = readOf(S, w.address) || {};
  const mem = API.walletOf(st(S).mem, w.address) || w;
  if (r.known === undefined) return [h("p.loading", tr("Reading your wallet…"))];
  // the sign-up's rules refused or gone, and the node reads no rules: say
  // so, and finish the sign-up (Finish reads the chain before it shows a
  // new recovery code); after money was taken in, in the words for that.
  // A record past the day its line shows still says why the button is
  // there.
  const unfinished = unfinishedSignup(mem, r);
  if (unfinished) {
    const gap = signupGap(S, mem);
    // the identity of that try still out, no gap to fill: finishing with a
    // new code waits until it goes through or its own window ends
    const idRec = (mem.activity || []).find((x) => x && x.kind === "identity");
    const out = !gap && identityOut(idRec);
    // while it is out, its words once, in the Finish button's place: not
    // also as the identity's own line above, nor as the message
    const ow = out ? outWords(idRec, now()) : null;
    const rows = gap ? [{ txId: null, bad: false, words: W.SIGNUP.gapIdentity }] : unfinished.taken ? [] : confirmRows(mem, now(), heardOf(S), out ? "identity" : null, { locked: lockedOf(S, mem.address), noRules: noRulesRead(r) });
    const { msg, lines } = homeSaid(S, rows, ow);
    // (not beside the page's message, which already names the step; nor
    // beside the gap's line, nor while that try's identity is out: they say
    // what comes next)
    const why = !gap && !out && !unfinished.taken && !rows.length && !st(S).msg ? h("p.statehead.bad", { role: "alert" }, W.SIGNUP.notInPlace) : null;
    // with money taken in, the heading says so; while that try's identity
    // is out, without the step the page doesn't offer yet
    return [...head(tr("Your 6529 wallet"), unfinished.taken ? (out ? W.SIGNUP.unfinishedOut : W.SIGNUP.unfinished) : null), msg, ...lines, why,
      r.balance !== undefined && r.balance !== null ? h("p.small", tr`Balance: ${W.num(units(String(r.balance)))} ${W.CUR}`) : null,
      out ? h("p.small.mt16", ow)
        : h("div.btns.mt16", btn(W.SIGNUP.finish, { icon: "key", on: () => (gap ? resendRules(S, A, mem, gap) : finishSignup(S, A, mem)) }))];
  }
  if (!r.known || !r.policy) {
    // a MetaMask wallet's protect that didn't go through, or may not: no
    // "in a minute"; its line says which
    const prot = (mem.activity || []).find((x) => x && x.kind === "protect" && x.state && x.state !== "in");
    // past its window (protectEnd) no block can take it any more, whatever
    // its reads answered: the wallet's own read at the head decides
    const late = !!prot && (prot.state !== "sent" || now() >= protectEnd(prot) || !!(confirmWords(prot, now(), heardOf(S), { noRules: noRulesRead(r) }) || [])[0]);
    // the Protect page again only once that try is over (refused in its
    // block, or past its window with nothing heard of it in a block) and
    // the wallet's read at the head answered (`known` set, false on a 404)
    // with no rules: not on a failed read, and not while the try can still
    // go through
    const over = !!prot && (prot.state === "failed" || (now() >= protectEnd(prot) && (prot.state === "gone" || (prot.state === "sent" && late))));
    const again = over && r.known !== undefined && !r.failed && !r.policy;
    // its sign-up open in another window of this node: finished there, not here in a minute
    const there = elsewherePending(S);
    const away = !!there && lc(there.address) === lc(mem.address);
    return [...head(tr("Your 6529 wallet"), r.failed ? tr("This app didn't get an answer about your wallet. It tries again in a few seconds.") : away ? W.SIGNUP.elsewhereHome : late ? tr("Your wallet's rules aren't in place.") : tr("Your wallet's rules aren't in place yet. They show here in a minute.")), ...(({ msg, lines }) => [msg, ...lines])(homeSaid(S, confirmRows(mem, now(), heardOf(S), null, { locked: lockedOf(S, mem.address), noRules: noRulesRead(r) }))),
      again ? h("div.btns.mt12", btn(W.LIMIT.again, { href: "/wallet/protect", cls: "btn-ghost" })) : null,
      r.balance !== undefined && r.balance !== null ? lineOnce(() => h("p.small", tr`Balance: ${W.num(units(String(r.balance)))} ${W.CUR}`), () => h("p.small.dim", UNREAD)) : null, waitingCard(S, A, w, r, mem), W.NOT_PUSHED ? h("p.cap.mt8", W.NOT_PUSHED) : null];
  }
  const wl = st(S), level = levelHandles(S.chain);
  // The wallet can stay open across activation. Expire the old rule read,
  // and ignore an answer from before the change of rules.
  if (!mem.handle && (wl.hr === undefined || (wl.hrLevel !== undefined && wl.hrLevel !== level))) {
    wl.hrLevel = level;
    wl.hr = "asking";
    API.readHandleRules().then((v) => {
      if (wl.hrLevel !== level) return;
      wl.hr = v === undefined || (v?.testPrefix === "t-") !== level ? "none" : v;
      A.rerender();
    });
  }
  const hr = st(S).hr === "asking" || st(S).hr === "none" ? undefined : st(S).hr;
  // a contact this browser doesn't know: the home page offers adding them again (E33)
  const ownRec = API.walletOf(API.ownMemory(), w.address);
  const contactUnknown = !!(r.policy && R.rolesOf(r.policy).helper.some((x) => !API.knownSigners(ownRec).some((k) => k.contact && lc(k.keyAddress) === lc(x.address))));
  const m = W.homeModel(r, mem, now(), { name: w.name, hr, contactUnknown });
  const nodes = m.nodes.map((n) => ({ ...n }));
  return [
    ...(({ msg, lines }) => [msg, ...lines])(homeSaid(S, confirmRows(mem, now(), heardOf(S), null, { locked: lockedOf(S, mem.address) }))),
    autoLeftCard(S, A, w.address),
    graphic({ nodes, balance: r.balance === undefined ? null : String(r.balance), ringWords: m.ringWords, locked: m.locked }),
    h("h1.h1.mb12", m.headline),
    h("p.lede", m.line),
    W.devOf(mem).metamask ? null : h("div.btns.mt16", m.canPay ? btn(tr("Pay"), { href: "/wallet/pay", cls: "btn-ghost" }) : null, btn(tr`Ask for ${W.CUR}`, { href: "/wallet/request", cls: "btn-ghost" })),
    waitingCard(S, A, w, r, mem),
    ...m.cards.map((cd) => card(S, A, w, cd)),
    ...helpCards(S, A),
    h("p.cap.mt16", W.NOT_PUSHED),
    h("p.cap.mt8", h("a", { href: "/wallet/help", "data-nav": "" }, tr("Help someone get their wallet back"))),
  ];
}
function card(S, A, w, cd) {
  const go = {
    "Stop this change": "/wallet/stop", "Add a signer": "/wallet/contact", "Replace a signer": "/wallet/replace", Change: "/wallet/limit", Lock: "/wallet/lock", Unlock: "/wallet/lock",
    "Add a recovery contact": "/wallet/contact", "Add your recovery contact again": "/wallet/contact", "All transactions": "/wallet/activity", Request: "/wallet/request", [`Ask for ${W.CUR}`]: "/wallet/request", Manage: "/wallet/devices", Check: "/wallet/check", "Didn't start this? Stop it": "/wallet/stop",
  };
  const acts = (cd.actions || (cd.action ? [cd.action] : [])).filter((a) => a !== "Later" || !st(S).flow.laterContact);
  if (cd.key === "address") {
    return h("div.card.wlcard.wl-address.mt16", h("p.small.m0", h("b", cd.title)), h("p.mono.small.mt8", cd.address),
      (() => { try { return qrCode(cd.raw, 3, tr("Your wallet's address")); } catch (_) { return null; } })(),
      h("div.btns.mt8", btn(tr("Copy"), { cls: "btn-ghost btn-sm", icon: "copy", on: async () => A.flash((await copyText(cd.raw)) ? tr("Copied.") : tr("Couldn't copy here. Select the address and copy it.")) })),
      cd.wrongNetwork ? h("p.cap.mt8", cd.wrongNetwork) : null, h("p.small.mt12", cd.words),
      h("div.btns.mt8", btn(tr`Ask for ${W.CUR}`, { href: "/wallet/request", cls: "btn-ghost btn-sm" })));
  }
  return h(`div.card.wlcard.wl-${cd.key}.mt16`, cd.title ? h("p.small.m0", h("b", cd.title)) : null, cd.lines && cd.lines.length ? cd.lines.map((l, i) => h("p.small" + (i ? ".mt4" : ".m0"), l)) : h("p.small.m0", cd.words), cd.stop ? h("p.cap.mt8", cd.stop) : null,
    cd.key === "pay" ? h("div.btns.mt12", btn(tr("Open Send"), { href: "/transactions/send", cls: "btn-ghost btn-sm" })) : null,
    acts.length ? h("div.btns.mt12", acts.map((a) => (a === "Later" ? btn(tr(a), { cls: "btn-ghost btn-sm", on: () => { st(S).flow.laterContact = true; A.rerender(); } }) : btn(tr(a), { href: go[a] || "/wallet", cls: "btn-ghost btn-sm" })))) : null);
}

// ---------------------------------------------------------------- pay (Part C 3)
function pay(S) { const F = st(S).flow; if (!F.pay) F.pay = { to: "", amt: "" }; return F.pay; }
function payPage(S, A, w) {
  const F = pay(S), r = readOf(S, w.address) || {};
  const mem = API.walletOf(st(S).mem, w.address) || w;
  if (!r.policy) return [...head(tr("Pay")), h("p.loading", tr("Reading your wallet…")), back()];
  if (r.pending && r.pending.kind === "recovery" && W.ownRecovery(r.pending, mem)) return [...head(tr("Pay"), W.ownRecoveryWords(r.pending, W.devOf(mem), { now: nodeMs(S) })), back()];
  if (W.devOf(mem).metamask) return [...head(tr("Pay"), tr`Pay from this wallet on the Send page, with ${W.devOf(mem).dev}.`), h("div.btns.mt16", btn(tr("Open Send"), { href: "/transactions/send" }))];
  const pol = r.policy, limit = BigInt(pol.dailyLimit);
  const bucket = { dailyLimit: limit, used: BigInt((r.everyday && r.everyday.used) || 0), atMs: (r.everyday && r.everyday.atMs) || 0 };
  const recips = mem.recipients || [];
  const reqCard = payRequestCard(S, A, F, mem);
  const to = h("input.input#wlto", { type: "text", value: F.to, list: "wlrecips", autocomplete: "off", spellcheck: "false", "aria-label": tr("Pay to") });
  to.addEventListener("input", () => { F.to = to.value.trim(); F.review = null; });
  const amt = h("input.input#wlamt", { type: "text", inputmode: "decimal", value: F.amt, autocomplete: "off", "aria-label": tr("Amount") });
  amt.addEventListener("input", () => { F.amt = amt.value; F.review = null; });
  const kids = [...head(tr("Pay")), msgLine(S), reqCard,
    h("label.field.mt16", { for: "wlto" }, h("span", "To")), to,
    h("datalist#wlrecips", recips.map((x) => h("option", { value: x.name || x.address }))),
    h("p.cap.mt4", tr`A saved recipient, an ${W.AT}name, or an address.`),
    h("label.field.mt16", { for: "wlamt" }, h("span", tr`Amount, in ${W.CUR}`)), amt,
    h("div.btns.mt20", btn(tr("Review"), { on: () => reviewPay(S, A, w, bucket) }))];
  if (F.review) kids.push(reviewBlock(S, A, w, F, bucket, pol, mem));
  kids.push(back());
  return kids;
}
async function reviewPay(S, A, w, bucket) {
  const F = pay(S);
  const a = parseAmount(F.amt);
  if (a.problem) return say(S, A, true, a.problem);
  const mem = API.walletOf(st(S).mem, w.address) || w;
  let to = null, name = null, isNew = false, viaTest = false;
  const typed = F.to, amount = F.amt;
  const handle = lookupHandle(typed, levelHandles(S.chain));
  F.review = null;
  const saved = (mem.recipients || []).find((x) => lc(x.name) === lc(F.to) || lc(x.address) === lc(F.to));
  const fromReq = F.request && F.reqCheck && F.reqCheck.ok && lc(F.request.wallet) === lc(F.to) ? F.request : null;
  if (fromReq) { to = lc(fromReq.wallet); name = F.reqName || null; }
  else if (saved && isTestHandle(handle)) return say(S, A, true, "This name also matches a saved recipient. Enter the full wallet address.");
  else if (saved) { to = saved.address; name = saved.name || null; }
  else if (handle) {
    try {
      const v = await getJson(`${API.ID_API}/identities/by-handle/${handle}?at=head`);
      if (typed !== F.to || amount !== F.amt || (isTestHandle(handle) && !levelHandles(S.chain))) return;
      if (!matchesHandle(handle, v.data)) return say(S, A, true, tr("This validator didn't say who that is. Try again in a minute."));
      const wallets = (v.data && v.data.wallets) || [];
      if (!wallets.length) return say(S, A, true, `@${displayHandle(handle)} has no wallet to pay yet.`);
      viaTest = isTestHandle(handle);
      to = viaTest ? paymentAddress(handle, v.data) : wallets[0];
      if (!to) return say(S, A, true, tr("This validator didn't say who that is. Try again in a minute."));
      name = "@" + displayHandle(handle);
    } catch (_) { return say(S, A, true, `There's no @${displayHandle(handle)}.`); }
  } else if (isAddress(F.to) && checksumOk(F.to)) {
    to = lc(F.to); isNew = !(mem.paid || []).some((x) => lc(x) === to);
  } else return say(S, A, true, tr`Pay to a saved recipient, an ${W.AT}name, or a full address.`);
  st(S).msg = null;
  const review = F.review = { to, name, isNew, viaTest, amount: a.units, left: R.leftNow(bucket, now()), requestId: fromReq ? fromReq.id : null };
  F.fee = null;
  A.rerender();
  // the fee shown before any approval: the fee limit this computer's own
  // draft of it signs, which the payment's draft then carries as it is
  const kept = (mem.signers || []).find((x) => x.keyType === 6);
  if (!kept) return;
  try {
    const d = await draftFor(S, API.draftRequest({ op: API.OP.BALANCE_TRANSFER, wallet: w.address, signer: API.passkeySigner(kept), lane: API.LANE.EVERYDAY,
      body: { assetId: S.chain.currency.asset_id, amount: a.units.toString(), recipientKind: 2, recipient: R.addressWord(to), memo: ZERO32 } }));
    if (F.review !== review) return;
    F.fee = API.maxFeeOf(d);
  } catch (e) {
    say(S, A, true, API.refusalWords(e));
    return;
  }
  A.rerender();
}
function reviewBlock(S, A, w, F, bucket, pol, mem) {
  const rv = F.review, P = pf();
  const who = rv.name || W.grouped(rv.to);
  const kids = [];
  if (rv.viaTest) kids.push(h("p.small", rv.name), h("p.mono.small", { dir: "ltr" }, W.groupedCase(rv.to)));
  if (rv.isNew) kids.push(h("p.small.bad", W.NEW_ADDRESS), h("p.mono.small", W.grouped(rv.to)));
  if (rv.amount <= rv.left) {
    if (F.fee === null || F.fee === undefined) { kids.push(h("p.loading", tr("Working out the fee…"))); return h("div.card.mt16.wlreview", kids); }
    kids.push(...W.payReview({ amount: rv.amount, to: who, fee: F.fee, left: rv.left }).map((t) => h("p.small", t)));
    kids.push(approveLine(P, mem.handle || null, undefined, API.passkeyNameOf(mem)));
    const big = rv.isNew && rv.amount >= 25n * R.BASE;
    if (big) kids.push(h("p.small", W.FIRST_PAY_WAIT));
    kids.push(h("div.btns.mt12", btn(F.busy ? tr("Approving…") : tr("Approve"), { icon: "check", busy: F.busy, disabled: F.busy, on: () => sendPay(S, A, w, rv, { wait: big }) })));
  } else {
    const sig = W.signersOf(pol, mem);
    const o = W.overLimit({ amount: rv.amount, bucket, now: now(), backup: sig.backup[0], contactName: sig.helper[0] ? sig.helper[0].name : "Your recovery contact" });
    kids.push(h("p.small", o.lead));
    for (const c of o.choices) {
      if (c.key === "later") kids.push(h("div.mt8", btn(c.label, { cls: "btn-ghost", on: () => sendPay(S, A, w, rv, { at: c.at }) }), h("p.cap.mt4", c.words)));
      if (c.key === "raise") kids.push(h("div.mt8", btn(c.label, { cls: "btn-ghost", href: "/wallet/limit" })));
      if (c.key === "backup") kids.push(h("div.mt8", btn(c.label, { cls: "btn-ghost", on: () => { F.withCode = true; A.rerender(); } })));
    }
    kids.push(h("p.cap.mt8", o.contact));
    if (F.withCode) {
      const inp = h("input.input.wlcodein#wlpaycode", { type: "text", autocomplete: "off", spellcheck: "false", "aria-label": tr("Your recovery code") });
      kids.push(h("p.small.mt12", W.CODE_FOR_PAYMENT), inp, approveLine(P, mem.handle || null, undefined, API.passkeyNameOf(mem)),
        h("div.btns.mt12", btn(tr("Approve"), { icon: "check", on: () => sendPay(S, A, w, rv, { codeText: inp.value }) })));
      if ((mem.codePays || 0) >= 2) kids.push(h("p.cap.mt8", W.CODE_NUDGE(bucket.dailyLimit)));
    }
  }
  return h("div.card.mt16.wlreview", kids);
}
// A payment: by this computer alone within what is left (EVERYDAY), with the
// code above it (MONEY), held to a time (lane 3, a not-before time), or held
// 10 minutes as a large first payment to a new address (Part C 3.3).
async function sendPay(S, A, w, rv, o = {}) {
  const F = pay(S);
  if (rv !== F.review || (rv.viaTest && !levelHandles(S.chain))) return;
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const kept = (mem.signers || []).find((x) => x.keyType === 6);
  if (!kept) return say(S, A, true, tr("This computer has no passkey for this wallet."));
  const P = API.passkeySigner(kept);
  let code = null;
  if (o.codeText !== undefined) {
    try { code = API.codeSigner(PK.parseRecoveryCode(o.codeText)); } catch (_) { return say(S, A, true, W.SIGNUP.typedWrong); }
    const isMember = ((readOf(S, w.address) || {}).policy || { members: [] }).members.some((m) => lc(R.wordAddress(m.id)) === lc(code.keyAddress));
    if (!isMember) { code.code.forget(); return say(S, A, true, tr("That's not this wallet's recovery code. Nothing was sent.")); }
  }
  const nb = o.at ? Math.floor(o.at) : o.wait ? now() + 10 * 60000 : undefined;
  // the review showed this computer's fee limit: the payment signs that one
  const shown = !code && !o.at && F.fee !== null && F.fee !== undefined ? BigInt(F.fee) : undefined;
  const req = API.draftRequest({ op: API.OP.BALANCE_TRANSFER, wallet: w.address, signer: P, cosigners: code ? [code] : [], lane: o.at ? API.LANE.HELD : API.LANE.EVERYDAY,
    // a future start needs its own end: the draft's default end counts from now
    notBefore: nb, expiresAt: nb ? nb + W.HELD_VALID_MS : undefined, maxFee: shown,
    body: { assetId: S.chain.currency.asset_id, amount: rv.amount.toString(), recipientKind: 2, recipient: R.addressWord(rv.to), memo: rv.requestId ? rv.requestId + "0".repeat(32) : ZERO32 } });
  F.busy = true; say(S, A, false, null);
  try {
    const d = nb ? await freshHeldDraft(S, w.address, req, (q) => draftFor(S, q, { mostFee: shown })) : await draftFor(S, req, { mostFee: shown });
    const [sigs] = await API.approveDrafts([d], [{ signer: P, cosigners: code ? [code] : [] }]);
    if (code) code.code.forget();
    let done;
    if (nb) {
      const submit = { unsigned: d.unsigned, signatures: sigs };
      const r = await API.holdPayment({ submit, txId: d.txId, notBeforeMs: nb });
      done = { held: true, sent: !!r.sent, local: { submit, sendAt: nb, until: Number(d.typedData.message.header.expiresAt), txId: d.txId, kind: "payment", ...freshHoldFlags(r), amount: rv.amount.toString(), to: rv.name || W.grouped(rv.to) } };
    } else {
      const [res] = await API.submitAll([d], [sigs]);
      if (!res.ok && !res.lost) throw res.error;
      done = {};
    }
    // sent now: "Sent. Confirming…" until a block has it; held: its own
    // words until it is sent at its time, then the same
    const act0 = { kind: "payment", amount: rv.amount.toString(), to: rv.name || rv.to, fee: (d.fee && d.fee.worst) || "0", txId: d.txId, at: now(), sendAt: nb || null,
      ...(rv.requestId ? { requestId: rv.requestId } : {}), until: Number(d.typedData.message.header.expiresAt) };
    // held, or already sent by the node (a fresh hold it answers
    // already_sent): "sent", and GET /tx decides
    const act = nb && !done.sent ? act0 : sentRec(act0);
    // the wallet's record as it is now, after the prompt: what the reads
    // wrote meanwhile (a mark put back, a payment settled) stays
    const cur = API.walletOf(st(S).mem, w.address) || mem;
    const next = API.upsertWallet(st(S).mem, { ...cur, paid: [...new Set([...(cur.paid || []), lc(rv.to)])], activity: [act, ...(cur.activity || [])].slice(0, 50),
      paidRequests: rv.requestId ? [...(cur.paidRequests || []), { id: rv.requestId, at: now(), txId: d.txId }] : cur.paidRequests,
      codePays: (cur.codePays || 0) + (code ? 1 : 0), held: done.local ? [...(cur.held || []), done.local] : cur.held });
    st(S).mem = next;
    await API.saveMemory(S, next);
    st(S).flow.pay = null;
    if (rv.isNew && !rv.name) st(S).flow.saveRecipient = rv.to;
    A.go("/wallet/activity");
  } catch (e) {
    if (code) code.code.forget();
    F.busy = false;
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
}

// ---------------------------------------------------------------- payment requests (Part C 3.4)
// A request binds the wallet, the currency, the amount, the end time and a
// request id, signed by one of the wallet's passkeys: one prompt, no fee,
// nothing sent. The payer's app checks the signature and that its key is
// one of the wallet's signers on the chain. App-level: no chain rule.
export function requestDigest(o) {
  const body = JSON.stringify({ v: 1, wallet: lc(o.wallet), asset: lc(o.asset), amount: String(o.amount), until: Number(o.until), id: lc(o.id), note: String(o.note || "") });
  return keccakBytes(new TextEncoder().encode("6529.PayRequest.v1" + body));
}
const keccakBytes = (b) => API.fromHex("0x" + keccak256(b));
function requestPage(S, A, w) {
  const F = st(S).flow.req || (st(S).flow.req = { amt: "", note: "" });
  const mem = API.walletOf(st(S).mem, w.address) || w;
  if (F.link) {
    return [...head(tr("Your request"), tr("Send this link, or show the QR code. Whoever pays sees your name, the amount and your note.")), h("div.mt12", (() => { try { return qrCode(F.link, 3, tr("Your payment request")); } catch (_) { return null; } })()),
      W.devOf(mem).metamask ? null : h("p.cap.mt8", W.WRONG_NETWORK),
      h("input.input.linkin.mt12", { type: "text", readonly: "", value: F.link, onfocus: (e) => e.currentTarget.select() }),
      h("div.btns.mt8", btn(tr("Copy the link"), { cls: "btn-ghost btn-sm", icon: "copy", on: async () => A.flash((await copyText(F.link)) ? tr("Copied.") : tr("Couldn't copy here. Select the link and copy it.")) }), btn(tr("A new request"), { cls: "btn-ghost btn-sm", on: () => { st(S).flow.req = null; A.rerender(); } })), back()];
  }
  const amt = h("input.input#wlreqamt", { type: "text", inputmode: "decimal", value: F.amt, "aria-label": tr("Amount") });
  amt.addEventListener("input", () => { F.amt = amt.value; });
  const note = h("input.input#wlreqnote", { type: "text", value: F.note, maxlength: "80", "aria-label": tr("A note") });
  note.addEventListener("input", () => { F.note = note.value; });
  return [...head(tr("Request money"), tr("One approval, no fee, nothing sent. Open for 24 hours.")), msgLine(S),
    h("label.field.mt16", { for: "wlreqamt" }, h("span", tr`Amount, in ${W.CUR}`)), amt,
    h("label.field.mt16", { for: "wlreqnote" }, h("span", tr("A note for the payer"))), note,
    approveLine(pf(), mem.handle || null, "this request", API.passkeyNameOf(mem)),
    h("div.btns.mt12", btn(tr("Approve"), { on: () => makeRequest(S, A, w) })), back()];
}
async function makeRequest(S, A, w) {
  const F = st(S).flow.req;
  const a = parseAmount(F.amt);
  if (a.problem) return say(S, A, true, a.problem);
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const kept = (mem.signers || []).find((x) => x.keyType === 6);
  if (!kept) return say(S, A, true, tr("This computer has no passkey for this wallet."));
  const o = { wallet: w.address, asset: S.chain.currency.asset_id, amount: a.units.toString(), until: now() + 24 * 3_600_000, id: "0x" + Array.from(PK.randomBytes(16), (x) => x.toString(16).padStart(2, "0")).join(""), note: F.note.trim() };
  try {
    const [sig] = await PK.approve(API.passkeyOf(kept), ["0x" + Array.from(requestDigest(o), (x) => x.toString(16).padStart(2, "0")).join("")]);
    F.link = `${location.origin}/wallet/pay#${encodeAsk({ ask: "pay", ...o, sig: sig.sig, proof: sig.proof })}`;
    st(S).msg = null;
    A.rerender();
  } catch (e) {
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
}
// A request opened on the Pay page: checked, then the form filled from it.
export async function checkRequest(ask, readWallet, nowMs) {
  if (!ask || ask.ask !== "pay") return { ok: false, words: tr("This link isn't a payment request.") };
  if (Number(ask.until) <= nowMs) return { ok: false, words: tr("This request ended. Ask for a new one.") };
  let key;
  try { key = PK.verify6(requestDigest(ask), API.fromHex(ask.sig), API.fromHex(ask.proof)).keyAddress; } catch (_) { return { ok: false, words: tr("This request wasn't made by the wallet it names, so it can't be paid from here.") }; }
  const r = await readWallet(ask.wallet);
  const member = r && r.policy ? r.policy.members.some((m) => lc(R.wordAddress(m.id)) === lc(key)) : lc(key) === lc(ask.wallet);
  if (!member) return { ok: false, words: tr("This request wasn't signed by the wallet it asks you to pay.") };
  return { ok: true };
}

function payRequestCard(S, A, F, mem) {
  if (F.request === undefined) {
    const ask = location.hash && location.hash.length > 8 ? decodeAsk(location.hash) : null;
    F.request = ask && ask.ask === "pay" ? ask : null;
    if (F.request) {
      F.to = lc(F.request.wallet);
      F.amt = W.num(F.request.amount);
      checkRequest(F.request, API.readWallet, now()).then((c) => { F.reqCheck = c; A.rerender(); });
      getJson(`${API.ID_API}/identities/by-wallet/${lc(F.request.wallet)}?at=head`).then((v) => { if (v.data && v.data.handle) { F.reqName = "@" + displayHandle(v.data.handle); A.rerender(); } }, () => {});
    }
  }
  if (!F.request) return null;
  const by = requestPaidBy(mem, F.request.id);
  const words = by && by.kind === "paid" ? W.requestPaid(by.at) : by && by.kind === "held" ? W.requestHeld(by.at) : by ? W.REQUEST_CONFIRMING
    : !F.reqCheck ? tr("Checking this request…") : F.reqCheck.ok ? W.requestWords({ owner: F.reqName, amount: F.request.amount, note: F.request.note, until: F.request.until }) : F.reqCheck.words;
  return h("div.card.mt12", h("p.small.m0", words));
}
// What this wallet's payments did for a request (`id`), by its marks:
// "paid" once one of them is in a block (or by a mark kept before marks
// named their payment, or whose record is no longer kept), "held" while
// one waits for its time, "sending" while one is sent and not settled;
// else null.
export function requestPaidBy(mem, id) {
  let best = null;
  for (const mk of (mem && mem.paidRequests) || []) {
    if (!mk || lc(mk.id) !== lc(id)) continue;
    const rec = mk.txId ? (mem.activity || []).find((x) => x && x.txId && lc(x.txId) === lc(mk.txId)) : null;
    if (!rec || rec.state === "in") return { kind: "paid", at: mk.at };
    if (!rec.state) best = best || { kind: "held", at: rec.sendAt || mk.at };
    else if (!rec.settled) best = { kind: "sending", at: mk.at };
  }
  return best;
}

// The wallet's everyday signer as a signer object: this computer's passkey,
// or MetaMask (EIP-1193 typed data, as Send signs) for a wallet protected
// on 6529.
const normalizeSig = (s) => { const x = String(s || "").replace(/^0x/, ""); if (!/^[0-9a-fA-F]{130}$/.test(x)) return null; const v = x.slice(128); return "0x" + x.slice(0, 128) + (v === "00" ? "1b" : v === "01" ? "1c" : v); };
// When a sign-up's identity stops waiting at the latest: its own window's
// end (its signed header's expiresAt). A record from before the page kept
// that has only when it was sent: the window the sign-up drafts (an hour)
// from then, with ten minutes for the node's clock, and the words say
// "about".
const SKEW_MS = 600_000;
const identityEnd = (rec) => (rec && Number(rec.until) > 0 ? Number(rec.until) : Number((rec && rec.sentAt) || now()) + API.DRAFT_VALID_MS + SKEW_MS);
// A sign-up's identity that can still go through: sent, or gone from this
// node alone (its peers can still hold it) before its own window ends.
const identityOut = (rec, t0 = now()) => !!rec && (rec.state === "sent" || (rec.state === "gone" && t0 < identityEnd(rec)));
// Whether wallet `mem`'s sign-up identity is out (identityOut).
const signupOut = (mem, t0 = now()) => identityOut(((mem && mem.activity) || []).find((x) => x && x.kind === "identity"), t0);
// Its words: when it lapses at the latest. Past that time it is still out
// only while it is sent with nothing heard of it in a block, whatever the
// validator answered: a time already gone would say nothing true, so the
// words wait for the validator instead.
const outWords = (rec, t0 = now()) => (t0 >= identityEnd(rec)
  ? W.SIGNUP.identityOutUnheard
  : W.SIGNUP.identityOut(W.when(identityEnd(rec)), !(Number(rec && rec.until) > 0)));
// Fills a sign-up's gap (signupGap) with its rules again. The bytes this
// browser kept of the first try's signed rules, inside their own window,
// go again as they are: no code, no prompt (a node that already holds them
// takes them as sent). Else the rules are drafted again from that try's
// own record (its body, its code's address and its number), the code typed
// back from the paper and proven against that address, in one prompt.
async function resendRules(S, A, mem, gap) {
  const rules = gap.rules, who = API.whose(S) || undefined;
  if (rules.unsigned && Array.isArray(rules.signatures) && Number(rules.until) > now()) {
    say(S, A, false, null);
    const [res] = await API.submitAll([{ unsigned: rules.unsigned, txId: rules.txId }], [rules.signatures]);
    if (!res.ok && !res.lost) return say(S, A, true, API.refusalWords(res.error), API.refusalDetail(res.error));
    // kept for the identity picked when it began, though the switch
    // picked another while the node took it (memOfFlow, keepOfFlow)
    const kept = memOfFlow(S, who);
    const wl = API.walletOf(kept, mem.address) || mem;
    await keepOfFlow(S, who, API.upsertWallet(kept, { ...wl, activity: (wl.activity || []).map((x) => (x && lc(x.txId) === lc(rules.txId) ? { ...x, state: "sent", sentAt: now() } : x)) }));
    return say(S, A, false, W.SIGNUP.resent);
  }
  const t = rules.template;
  if (!t || !t.policy || !t.code || !/^\d+$/.test(String(t.nonce))) return say(S, A, true, W.SIGNUP.cantResend);
  const kept = (mem.signers || []).find((x) => x.keyType === 6);
  if (!kept) return say(S, A, true, W.SIGNUP.cantResend);
  st(S).flow.su = null;
  const F = su(S);
  await goOn(S, mem.address);
  Object.assign(F, { pk: { ...API.passkeyOf(kept), keyAddress: kept.keyAddress }, handle: mem.handle || "", raw: null, step: 5, mode: "resend",
    resend: { policy: t.policy, code: lc(t.code), nonce: String(t.nonce), until: identityEnd(gap.identity) }, identityHad: objectId(gap.identity.txId, 0, 0x0101) });
  say(S, A, false, null);
  askGift(S, A);
  A.rerender();
}
// Which of this computer's remembered signers pays every day: MetaMask for
// a wallet protected on 6529, else this computer's passkey. Its kind and
// key only, for links and checks.
// Finishes a sign-up whose rules didn't go through after it took money in:
// the sign-up again from a new recovery code, with this computer's passkey.
// The chain is read first (resumeSignup): rules that landed after all are
// kept, never set again from a new code.
async function finishSignup(S, A, mem) {
  st(S).flow.su = null;
  await resumeSignup(S, A, { address: mem.address, startedMs: now() });
}
// The sign-up goes on, for the wallet at `address`: remembered as one to
// finish only once it takes a step (a new code, or that try's typed back),
// so a refusal writes nothing.
async function goOn(S, address) {
  // set again even when it names this wallet: taken up again is a new
  // start, so an end another tab marked earlier doesn't drop it
  st(S).mem = API.setPending(st(S).mem, address, now());
  await API.saveMemory(S, st(S).mem);
}
// Money sent to this wallet before it signed anything, still waiting for it
// (rule version 11): what the sign-up didn't take in. A passkey wallet takes
// it in with this computer's passkey alone (an everyday change, which a
// lock doesn't stop: chain-tx wallet_rules.rs); a MetaMask wallet on the
// Claim page.
function waitingCard(S, A, w, r, mem) {
  const take = API.claimPick(r.waiting && r.waiting.items, st(S).flow.takenHere || []);
  if (!take.ids.length) return null;
  const F = st(S).flow.take || {};
  const mm = W.devOf(mem).metamask;
  return h("div.card.wlcard.wl-waiting.mt16", h("p.small.m0", h("b", W.TAKE.title(take.total))), h("p.small.mt8", W.TAKE.words(take.soonest)),
    mm ? [h("p.cap.mt8", W.TAKE.metamask), h("div.btns.mt12", btn(tr("Open Claim"), { href: "/claim", cls: "btn-ghost btn-sm" }))]
      // the approval itself is the browser's, when the step opens there
      : [inApp(S) ? null : approveFor(S, w, W.TAKE.what), passkeyPlace(S, A, "/wallet") || h("div.btns.mt12", btn(F.busy ? tr("Approving…") : W.TAKE.button, { icon: "check", cls: "btn-sm", busy: F.busy, disabled: F.busy, on: () => takeIn(S, A, w, take) }))]);
}
// Takes in `take` (claimPick's) with this computer's passkey: one claim,
// its body the page's own, checked before the passkey sees it, sent only
// when its signature list is whole.
async function takeIn(S, A, w, take) {
  const F = st(S).flow.take || (st(S).flow.take = {});
  if (F.busy) return;
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const P = everydaySigner(mem);
  if (!P || P.keyType !== 6) return say(S, A, true, tr("This computer has no passkey for this wallet."));
  F.busy = true;
  say(S, A, false, null);
  try {
    const plan = { signer: P };
    const d = await draftFor(S, API.draftRequest({ op: API.OP.PENDING_CLAIM, wallet: w.address, signer: P, lane: API.LANE.EVERYDAY, body: API.claimBody(take.ids) }));
    if (BigInt(take.total) <= API.maxFeeOf(d)) throw saying(W.TAKE.tooSmall);
    const sigs = await API.approveDrafts([d], [plan]);
    if (!API.signedWhole([plan], sigs)) throw saying(W.SIGNUP.notWhole);
    const [res] = await API.submitAll([d], sigs);
    if (!res.ok && !res.lost) throw res.error;
    st(S).flow.takenHere = [...(st(S).flow.takenHere || []), ...take.ids];
    const next = API.upsertWallet(st(S).mem, { ...mem, activity: [{ kind: "taken", amount: take.total, txId: d.txId, at: now() }, ...(mem.activity || [])].slice(0, 50) });
    st(S).mem = next;
    await API.saveMemory(S, next);
    F.busy = false;
    say(S, A, false, W.TAKE.sent(take.total));
  } catch (e) {
    F.busy = false;
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
}
export function everydayKey(mem) {
  const ss = mem.signers || [];
  const k = ss.find((x) => x.keyType === 1) || ss.find((x) => x.keyType === 6 && x.label === "This computer") || ss.find((x) => x.keyType === 6 && !x.contact);
  return k ? { keyType: k.keyType, keyAddress: k.keyAddress } : null;
}
export function everydaySigner(mem) {
  const mm = (mem.signers || []).find((x) => x.keyType === 1);
  if (mm) {
    return { keyType: 1, keyAddress: mm.keyAddress, ethSign: async (d) => {
      const eth = typeof window !== "undefined" ? window.ethereum : null;
      if (!eth) throw Object.assign(new Error("no wallet app"), { words: tr("There's no wallet app in this browser. Open this page where your wallet app is.") });
      let sig;
      try { sig = await eth.request({ method: "eth_signTypedData_v4", params: [mm.keyAddress, JSON.stringify(d.typedData)] }); } catch (e) { throw Object.assign(new Error("cancelled"), { kind: e && e.code === 4001 ? "cancelled" : "failed", words: e && e.code === 4001 ? null : tr("Your wallet app didn't approve. Nothing was sent.") }); }
      const n = normalizeSig(sig);
      if (!n) throw Object.assign(new Error("bad signature"), { words: tr("Your wallet app gave an approval the 6529 network can't use. Nothing was sent.") });
      return n;
    } };
  }
  const kept = (mem.signers || []).find((x) => x.keyType === 6 && x.label === "This computer") || (mem.signers || []).find((x) => x.keyType === 6 && !x.contact);
  return kept ? API.passkeySigner(kept) : null;
}

// ---------------------------------------------------------------- the rules: one change at a time
// A POLICY_SET (or a recovery, a lock, a stop) drafted, approved by this
// computer and the code where needed, and sent on the right lane.
export async function change(S, A, w, { op, opVersion = 1, body, codeText, lane = API.LANE.EVERYDAY, record, newSigners = [], usePasskey = true, extra = [], principal = null }) {
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const P = usePasskey ? everydaySigner(mem) : null;
  let code = null;
  if (codeText !== undefined) {
    try { code = API.codeSigner(PK.parseRecoveryCode(codeText)); } catch (_) { say(S, A, true, W.SIGNUP.typedWrong); return false; }
  }
  const signer = P || code;
  if (!signer) { say(S, A, true, tr("This needs this computer's passkey or your recovery code.")); return false; }
  const cos = P && code ? [code] : [];
  const steps = [{ op, opVersion, body, lane }, ...extra];
  try {
    const ds = [], plans = [];
    for (const stp of steps) {
      const nonce = nonceFor(ds.map((x) => x.typedData.message.header), stp, w.address, principal);
      const req = API.draftRequest({ op: stp.op, opVersion: stp.opVersion || 1, wallet: w.address, principal: stp.principal || principal, signer, cosigners: stp.solo ? [] : cos, newSigners: stp.newSigners || newSigners, lane: stp.lane, nonce, batch: steps.length, body: stp.body });
      const d = await draftFor(S, req);
      ds.push(d);
      plans.push({ signer, cosigners: stp.solo ? [] : cos, newSigners: stp.newSigners || newSigners });
    }
    const sigs = await API.approveDrafts(ds, plans);
    if (code) code.code.forget();
    const out = await API.submitAll(ds, sigs);
    const bad = out.find((x) => !x.ok && !x.lost);
    if (bad) throw bad.error;
    // the wallet's record as it is now, after the prompt
    const cur = API.walletOf(st(S).mem, w.address) || mem;
    const next = API.upsertWallet(st(S).mem, { ...cur, activity: [...(record ? [sentRec({ ...record, txId: ds[0].txId, at: now() })] : []), ...(cur.activity || [])].slice(0, 50) });
    st(S).mem = next;
    await API.saveMemory(S, next);
    return true;
  } catch (e) {
    if (code) code.code.forget();
    say(S, A, true, FAIL_WORDS(e, W.devOf(mem)), API.refusalDetail(e));
    return false;
  }
}
// The number a step takes: one more than the last step of the same change
// drafted in its namespace (its principal, its keyId and its line:
// pending.js nonceSpace), or none for its namespace's first, so the node
// gives that one the next number of its own namespace. `drafted`: the
// headers of the steps drafted before it, in order. A device removal's end
// of an identity's Auto-approve counts in the identity's namespace, not
// the wallet's; revokes in one identity, another, then the first again:
// the third follows the first.
export function nonceFor(drafted, next, wallet, principal = null) {
  if (!next) return undefined;
  const there = nonceSpace({ principal: next.principal || principal, signer: wallet, lane: next.lane });
  let last;
  for (const hd of drafted || []) if (there && spaceOfHeader(hd) === there) last = hd.nonce;
  return last === undefined || last === null ? undefined : (BigInt(last) + 1n).toString();
}
// The number the step after `header` takes, with that one step drafted.
export const nonceAfter = (header, next, wallet, principal = null) => (header ? nonceFor([header], next, wallet, principal) : undefined);
const codeBox = (id) => h("input.input.wlcodein#" + id, { type: "text", autocomplete: "off", spellcheck: "false", "aria-label": tr("Your recovery code") });

// ---------------------------------------------------------------- the keys this browser knows (E33)
// A rules body this tab signs (POLICY_SET or RECOVERY_START at opVersion
// 2) comes from the tab's own templates (wallet-rules.js twoSignerPolicy,
// defaultPolicy), never from the node's read of the wallet's rules. The
// read gives only the daily limit, the recovery delay and the solo stop's
// place, and the read's rules must be exactly that template over keys
// this browser knows itself: those in its own storage (API.knownSigners,
// never the node's copy), and the recovery code typed now. A key the new
// body carries on must be one of those; one it drops needn't be.
export const UNKNOWN_SIGNER = "Your validator lists a signer for this wallet that this computer doesn't know, so nothing was signed. If you added it on another computer, make this change there. If you didn't add it, don't change your rules on this computer.";
// A contact this browser doesn't know: what to do next, in plain words,
// with no promise of when (2 Dec).
export const UNKNOWN_CONTACT = "This wallet has a recovery contact this computer doesn't know. Add your recovery contact again on this computer to change these rules.";
export const UNKNOWN_CONTACT_RECOVERY = "This wallet has a recovery contact this computer doesn't know. Choose \"Use your recovery code and ask your recovery contact\" instead.";
export const UNKNOWN_CONTACT_STOLEN = "This wallet has a recovery contact this computer doesn't know. Choose \"Lock now, then recover with your recovery contact\" instead.";
export const UNKNOWN_CONTACT_REPLACE = "This wallet has a recovery contact this computer doesn't know. Replace your recovery code on the computer you added your contact from. If you no longer have that computer, recover your wallet with your recovery contact.";
const rulesCanon = (p) => JSON.stringify([Number(p.version), (p.members || []).map((m) => [Number(m.kind), lc(m.id)]), (p.nodes || []).map((n) => [Number(n.class), Number(n.op), (n.inputs || []).map(Number), lc(n.arg)]),
  String(p.dailyLimit), Number(p.recoveryDelayDays), R.soloOf(p)]);
// The wallet's rules as this tab writes them: { everyday, backup, contact
// ({ address, kind } or null), limit, days, solo, template (the rules
// rebuilt), make(changes) (the rules with changes), known: { everyday
// (one each), backup, contact } } when `pol`, the node's read, is exactly
// the tab's template; else null. `own`: this browser's own record of the
// wallet; `typedCode`: the address of the recovery code typed now.
export function trustedRules(own, pol, typedCode = null, o = {}) {
  const t = templateRules(own, pol, typedCode);
  // its limit, delay, solo stop and contact kind: the ones this browser
  // wrote (valuesOk); `o.replaced`: the change sets all but the delay
  return t && valuesOk(own, t, !!o.replaced) ? t : null;
}
// The read's rules as the tab's template, the values not yet checked.
function templateRules(own, pol, typedCode) {
  if (!pol || !Array.isArray(pol.members) || !Array.isArray(pol.nodes)) return null;
  let roles;
  try { roles = R.rolesOf(pol); } catch (_) { return null; }
  if (roles.other.length || roles.backup.length !== 1 || roles.helper.length > 1 || !roles.everyday.length) return null;
  const everyday = roles.everyday.map((m) => lc(m.address)), backup = lc(roles.backup[0].address);
  const contact = roles.helper[0] ? { address: lc(roles.helper[0].address), kind: roles.helper[0].kind } : null;
  let limit;
  try { limit = BigInt(String(pol.dailyLimit)); } catch (_) { return null; }
  const days = Number(pol.recoveryDelayDays), solo = R.soloOf(pol);
  const make = (o = {}) => {
    const c = "contact" in o ? o.contact : contact;
    const lim = { dailyLimit: o.dailyLimit !== undefined ? BigInt(o.dailyLimit) : limit, days };
    return c ? R.defaultPolicy(o.everyday || everyday, o.backup || backup, c.address, { ...lim, contactKind: c.kind }) : R.twoSignerPolicy(o.everyday || everyday, o.backup || backup, { ...lim, solo: o.solo !== undefined ? o.solo : solo });
  };
  let template;
  try { template = make(); } catch (_) { return null; }
  if (rulesCanon(template) !== rulesCanon(pol)) return null;
  const mine = new Map(API.knownSigners(own).map((x) => [lc(x.keyAddress), x]));
  const device = (a) => { const k = mine.get(a); return !!k && !k.contact && (k.keyType === 6 || k.keyType === 1); };
  return {
    everyday, backup, contact, limit, days, solo, template, make,
    known: { everyday: everyday.map(device), backup: (!!typedCode && lc(typedCode) === backup) || (mine.get(backup) || {}).keyType === 5, contact: !contact || !!(mine.get(contact.address) || {}).contact },
  };
}
// A browser with a complete record of the wallet's signers set the whole
// signer set itself: it signed the wallet up or protected it (its first
// rules), added a contact, or started a recovery whose new rules name only
// keys it knows (`rulesHere`; the first rules of a wallet made before this
// release are told by their "rules" record). Elsewhere it can't tell "no
// contact" from a contact the read left out, so it changes no rules there.
export const FRESH_RULES_CONTACT = "Change these rules on the computer you set them up on, or add your recovery contact again on this one first.";
export const FRESH_RULES = "Change these rules on the computer you set them up on, or add a recovery contact on this one first.";
export const recordComplete = (own) => !!own && ((Number.isFinite(Number(own.rulesHere)) && Number(own.rulesHere) > 0) || (own.activity || []).some((a) => a && (a.kind === "rules" || a.kind === "protect")));
// A signer this browser remembers, as the person knows it.
function signerName(x) {
  if (x.contact) return x.label && x.label !== "Your recovery contact" ? `your recovery contact ${x.label}` : "your recovery contact";
  if (x.keyType === 5) return "your recovery code";
  if (x.keyType === 1) return x.label && x.label !== "MetaMask" && API.nameOk(x.label) ? x.label : "your wallet app";
  return !x.label || x.label === "This computer" ? "this computer's passkey" : x.label;
}
// The values this browser last wrote into the wallet's rules (`rulesRec`:
// { limit, days, solo, kind, from, prev }): the daily limit, the recovery
// delay, the solo stop's place (255 for none) and the contact's kind (null
// for none), from `from`, with the values before them (`prev`) until an
// hour after `from` (a looser change waits on the chain). A read whose
// values differ is refused: a node can't slip a shorter delay or a higher
// limit into an unrelated change. The tab never writes another delay than
// R.DEFAULT_RECOVERY_DAYS or another contact kind than R.HELPER.
export const STALE_RULES_CONTACT = "These rules aren't the ones this computer last set, so nothing was signed. Change them on the computer that set them, or add your recovery contact again on this computer.";
export const STALE_RULES = "These rules aren't the ones this computer last set, so nothing was signed. Change them on the computer that set them, or add a recovery contact on this computer.";
const valuesOf = (t) => ({ limit: t.limit.toString(), days: t.days, solo: t.solo, kind: t.contact ? t.contact.kind : null });
// Whether the read's values `t` are ones this browser wrote (or, with no
// record, the tab's own choices: the delay and kind always, the solo stop
// the first device or this computer). `replaced`: the change sets the
// limit, solo stop and contact itself (adding a contact), so only the
// delay counts.
function valuesOk(own, t, replaced = false) {
  if (t.days !== R.DEFAULT_RECOVERY_DAYS || (t.contact && t.contact.kind !== R.HELPER)) return false;
  if (replaced) return true;
  const rec = own && own.rulesRec && typeof own.rulesRec === "object" ? own.rulesRec : null;
  const v = valuesOf(t);
  const same = (x) => !!x && String(x.limit) === v.limit && Number(x.days) === v.days && Number(x.solo) === v.solo && (x.kind === undefined ? null : x.kind) === v.kind;
  if (rec) return same(rec) || (!!rec.prev && Number(rec.from) + 3_600_000 > Date.now() && same(rec.prev));
  // a record made before this release: the limit its newest "limit" or
  // "rules" activity names (while a raise waits, the one before it too)
  const limits = activityLimits(own);
  if (limits && !limits.includes(v.limit)) return false;
  if (t.contact) return t.solo === R.SOLO_NONE;
  const here = API.knownSigners(own).find((x) => x.keyType === 6 && x.label === "This computer" && !x.contact);
  return t.solo === 0 || (!!here && t.everyday[t.solo] === lc(here.keyAddress));
}
// The daily limits a record made before this release allows, from its
// activity: the newest "limit" or "rules" entry's, and while a raise waits
// (`at` is when it was made, so for the policy delay after) the one before
// it too; null with none.
function activityLimits(own) {
  const acts = ((own && own.activity) || []).filter((a) => a && (a.kind === "limit" || a.kind === "rules" || a.kind === "protect") && /^\d+$/.test(String(a.limit)));
  if (!acts.length) return null;
  const [newest, before] = acts;
  const out = [String(newest.limit)];
  if (newest.kind === "limit" && newest.raise && Number(newest.at) + R.POLICY_DELAY_MS + 3_600_000 > Date.now() && before) out.push(String(before.limit));
  return out;
}
// A wallet record with the rules this browser just wrote: `vals` from
// `from` (now for a stricter change), the values in force before kept
// until then.
export function withRules(rec, vals, from, before = null) {
  const cur = rec && rec.rulesRec && typeof rec.rulesRec === "object" ? { limit: rec.rulesRec.limit, days: rec.rulesRec.days, solo: rec.rulesRec.solo, kind: rec.rulesRec.kind } : before;
  return { ...rec, rulesHere: Date.now(), rulesRec: { limit: String(vals.limit), days: vals.days, solo: vals.solo, kind: vals.kind === undefined ? null : vals.kind, from, prev: from > Date.now() && cur ? cur : null } };
}
export const missingWords = (x) => tr`Your validator doesn't list ${signerName(x)}, which this computer added, so nothing was signed. If you changed your wallet on another computer, make this change on that computer. If you didn't, don't change your rules on this computer until your validator lists ${signerName(x)} again.`;
// The first signer this browser remembers for the wallet that the read
// leaves out, or null: but one not in force yet (`from`), one a change
// replaced (`until`), and those the change itself replaces (`except`, all
// codes with `codes`, all contacts with `contacts`).
function missingRemembered(own, t, { except = [], codes = false, contacts = false } = {}) {
  const inRead = new Set([...t.everyday, t.backup, ...(t.contact ? [t.contact.address] : [])]);
  const t0 = Date.now();
  return API.knownSigners(own).find((x) => {
    const a = lc(x.keyAddress);
    if (inRead.has(a) || except.includes(a)) return false;
    if ((x.from && Number(x.from) > t0) || (x.until && Number(x.until) <= t0)) return false;
    if (x.keyType === 5) return !codes;
    if (x.contact) return !contacts;
    return x.keyType === 6 || x.keyType === 1;
  }) || null;
}
// The trusted rules of wallet `w` for a change whose new body carries on
// `carry` (any of "everyday", "backup", "contact"): { t, own }, or
// { words }. `o`: { fresh (the change sets the whole signer set, so a
// record that isn't complete may make it), except (addresses the change
// removes), codes, contacts (the change replaces them) }.
function rulesFor(w, r, typedCode, carry, o = {}) {
  const own = API.walletOf(API.ownMemory(), w);
  const hasContact = !!(r && r.policy && Array.isArray(r.policy.members) && (() => { try { return R.rolesOf(r.policy).helper.length > 0; } catch (_) { return false; } })());
  if (!o.fresh && !recordComplete(own)) return { words: hasContact ? FRESH_RULES_CONTACT : FRESH_RULES };
  const t = templateRules(own, r && r.policy, typedCode);
  if (!t) return { words: UNKNOWN_SIGNER };
  // the code typed is one this browser remembers, and the read lists another
  if (typedCode && lc(typedCode) !== t.backup) {
    const rem = API.knownSigners(own).find((x) => x.keyType === 5 && lc(x.keyAddress) === lc(typedCode));
    if (rem) return { words: missingWords(rem) };
  }
  if (carry.includes("backup") && !t.known.backup) return { words: typedCode ? W.CODE_NOT_THIS : UNKNOWN_SIGNER };
  if (carry.includes("everyday") && !t.known.everyday.every(Boolean)) return { words: UNKNOWN_SIGNER };
  if (carry.includes("contact") && !t.known.contact) return { words: UNKNOWN_CONTACT };
  // nothing this browser remembers is left out of the read: one left out
  // would be dropped from the rules the change signs. A code the person
  // typed that the read lists covers a code replaced on another computer.
  const miss = missingRemembered(own, t, { except: (o.except || []).map(lc), codes: !!o.codes || (!!typedCode && lc(typedCode) === t.backup), contacts: !!o.contacts });
  if (miss) return { words: missingWords(miss) };
  // the limit, delay, solo stop and contact kind: the ones this browser wrote
  if (!valuesOk(own, t, !!o.contacts)) return { words: t.contact ? STALE_RULES_CONTACT : STALE_RULES };
  return { t, own };
}
// The rules a change leaves, in plain words, for its confirm screen: from
// this browser's own trusted reading of them (trustedRules), never the
// node's words. `ch`: { dailyLimit, newCode, contact: { name } | null
// (a new contact) , removing (an address) }. Null when the rules can't be
// trusted here (the Approve then says why).
export function afterLines(own, pol, ch = {}) {
  if (!recordComplete(own) && !ch.contact) return null;
  const t = trustedRules(own, pol, null, { replaced: !!ch.contact });
  if (!t) return null;
  // only rules over keys this browser knows, nothing it remembers left out
  const gone = lc(ch.removing || "");
  if (!t.everyday.every((a, i) => a === gone || t.known.everyday[i]) || (!ch.contact && !t.known.contact)) return null;
  if (missingRemembered(own, t, { except: gone ? [gone] : [], codes: true, contacts: !!ch.contact })) return null;
  const names = new Map(API.knownSigners(own).map((x) => [lc(x.keyAddress), x]));
  const devName = (a) => { const x = names.get(a); return !x ? "a device this computer doesn't know" : x.keyType === 1 ? (x.label && x.label !== "MetaMask" && API.nameOk(x.label) ? x.label : "your wallet app") : !x.label || x.label === "This computer" ? "this computer" : x.label; };
  const devices = t.everyday.filter((a) => a !== lc(ch.removing || ""));
  const contact = ch.contact !== undefined ? ch.contact : t.contact ? { name: (names.get(t.contact.address) || {}).label || "your recovery contact" } : null;
  const cname = contact ? (contact.name && contact.name !== "Your recovery contact" ? contact.name : "your recovery contact") : null;
  const limit = ch.dailyLimit !== undefined && ch.dailyLimit !== null ? BigInt(ch.dailyLimit) : t.limit;
  const devs = listOf(devices.map(devName));
  const solo = contact ? null : devName(devices[Math.max(0, Math.min(devices.length - 1, ch.removing ? 0 : t.solo))] || "");
  return [
    "After this change:",
    `Pays on its own, up to the daily limit: ${devs}.`,
    `Daily limit: ${W.num(limit)} ${W.CUR} a day.`,
    `Recovery code: ${ch.newCode ? "your new recovery code" : "the recovery code you keep at home"}.`,
    `Recovery contact: ${cname || "none"}.`,
    `A recovery by your code alone waits ${t.days} ${t.days === 1 ? "day" : "days"}.`,
    contact ? `Stops a recovery: your recovery code, or ${devs} with ${cname}.` : `Stops a recovery: ${devs} with your recovery code, or ${solo} alone, once in 30 days.`,
  ];
}
// A recovery's new rules, for its confirm screen: this computer's new
// passkey, the code typed, the contact the wallet has (by this browser's
// name for them), the limit recoveryLimit gives and the tab's delay.
export function recoveryLines(own, pol, cname) {
  if (!pol) return null;
  const c = cname ? (cname === "your recovery contact" ? cname : cname) : null;
  return [
    "After this change:",
    "Pays on its own, up to the daily limit: this computer, with the new passkey it saves.",
    `Daily limit: ${W.num(recoveryLimit(own, pol))} ${W.CUR} a day.`,
    "Recovery code: the recovery code you type here.",
    `Recovery contact: ${c || "none"}.`,
    `A recovery by your code alone waits ${R.DEFAULT_RECOVERY_DAYS} days.`,
    c ? `Stops a recovery: your recovery code, or this computer with ${c}.` : "Stops a recovery: this computer with your recovery code, or this computer alone, once in 30 days.",
  ];
}
const listOf = (xs) => (xs.length <= 1 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);
const afterBlock = (lines) => (lines ? h("div.card.mt12.wlafter", lines.map((l, i) => h(i ? "p.small.m0" : "p.small.m0", i ? l : h("b", l)))) : null);
// The values a rules change made here wrote, kept in this browser's own
// record of the wallet.
async function rulesWritten(S, address, vals, from, before) {
  const mem = API.walletOf(st(S).mem, address);
  if (!mem) return;
  const next = API.upsertWallet(st(S).mem, withRules(mem, vals, from, before));
  st(S).mem = next;
  await API.saveMemory(S, next);
}
// A waiting change of the rules this browser stopped: if it was one this
// browser wrote (its record ahead of now), the record goes back to the
// values before it, the signers it added (`from` ahead) go, and the ones it
// was to replace (`until` ahead) stay.
export function stoppedRecord(mem, t0 = Date.now()) {
  const rec = mem && mem.rulesRec;
  const back = rec && rec.prev && Number(rec.from) > t0 ? { rulesRec: { ...rec.prev, from: t0, prev: null } } : {};
  const signers = (mem.signers || []).filter((x) => !(x && x.from && Number(x.from) > t0)).map((x) => {
    if (!(x && x.until && Number(x.until) > t0)) return x;
    const { until, ...rest } = x;
    return rest;
  });
  return { ...mem, ...back, signers };
}
async function rulesStopped(S, address) {
  const mem = API.walletOf(st(S).mem, address);
  if (!mem) return;
  const next = API.upsertWallet(st(S).mem, stoppedRecord(mem));
  st(S).mem = next;
  await API.saveMemory(S, next);
}
// A recovery's daily limit: the one this browser wrote, else the read's
// but never above the default (a node can only lower it); and its delay
// is always the tab's.
function recoveryLimit(own, pol) {
  const rec = own && own.rulesRec;
  if (rec && /^\d+$/.test(String(rec.limit))) return BigInt(rec.limit);
  let read;
  try { read = BigInt(String(pol.dailyLimit)); } catch (_) { read = R.DEFAULT_LIMIT; }
  return read < R.DEFAULT_LIMIT ? read : R.DEFAULT_LIMIT;
}
// The address of the recovery code typed, or null; its key is forgotten.
function codeAddressOf(text) {
  try { const c = API.codeSigner(PK.parseRecoveryCode(text)); const a = c.keyAddress; c.code.forget(); return a; } catch (_) { return null; }
}

// ---------------------------------------------------------------- Lock (Part C 4.5)
function lockPage(S, A, w) {
  const r = readOf(S, w.address) || {};
  const ls = r.policy ? R.lockState(r.lock, r.pending && r.pending.kind === "recovery" ? r.pending : null, now()) : { locked: false };
  if (ls.locked) {
    const box = codeBox("wlunlock");
    const d = W.devOf(API.walletOf(st(S).mem, w.address) || w);
    return [...head(tr("Unlock your wallet"), W.lockedWords(ls, d)), msgLine(S), h("p.small.mt12", tr`Type your recovery code to unlock with ${d.dev}.`), box,
      approveFor(S, w, "this unlock"),
      h("div.btns.mt12", btn(tr("Unlock"), { icon: "lock", on: async () => { if (await change(S, A, w, { op: API.OP.WALLET_LOCK, body: { action: 2 }, codeText: box.value, lane: API.LANE.SAFETY, record: { kind: "unlock", by: `${d.dev} and your recovery code` } })) A.go("/wallet"); } })), back()];
  }
  const d = W.devOf(API.walletOf(st(S).mem, w.address) || w);
  return [...head(tr("Lock your wallet"), W.lockAsk(now() + R.LOCK_MS, d)), msgLine(S), approveFor(S, w, "this lock"),
    h("div.btns.mt12", btn(tr("Lock"), { icon: "lock", on: async () => { if (await change(S, A, w, { op: API.OP.WALLET_LOCK, body: { action: 1 }, lane: API.LANE.SAFETY, record: { kind: "lock", by: d.dev, lapseAtMs: now() + R.LOCK_MS } })) A.go("/wallet"); } })), back()];
}

// ---------------------------------------------------------------- stop a waiting change (Part C 4.6)
function stopPage(S, A, w) {
  const r = readOf(S, w.address) || {};
  if (!r.pending) return [...head(tr("Nothing is waiting")), h("p.lede", tr("No change to your wallet is waiting.")), back()];
  const hasContact = r.policy && R.rolesOf(r.policy).helper.length > 0;
  const box = codeBox("wlstop");
  const wm = API.walletOf(st(S).mem, w.address) || w;
  const d = W.devOf(wm);
  if (r.pending.kind === "recovery" && W.ownRecovery(r.pending, wm)) return [...head(tr("Your recovery"), W.ownRecoveryWords(r.pending, d, { now: nodeMs(S) })), back()];
  const solo = W.soloStopOf(r, wm, now());
  const soloBlock = !solo ? null : solo.can
    ? h("div.card.mt16", h("p.small.m0", W.soloStopWords(solo.stopAt, solo.earliestNext, {}, d)),
      h("div.btns.mt8", btn(tr`Stop it with ${d.dev} alone`, { cls: "btn-ghost", on: () => soloStop(S, A, w, r, solo) })))
    : h("p.cap.mt12", W.soloUsed(d));
  return [...head(tr("Stop this change"), W.waitingWords(r.pending, null, { now: nodeMs(S) }, r.policy, wm)), msgLine(S), soloBlock, h("p.small", W.stopWords(hasContact, undefined, d)),
    h("p.small.mt12", tr("Type your recovery code.")), box, approveFor(S, w, "this stop"),
    h("div.btns.mt12", btn(tr("Stop this change"), { icon: "stop", on: async () => {
      // the backup alone meets STOP once a contact is added; before that, this computer and the code (B4)
      if (await change(S, A, w, { op: API.OP.POLICY_CANCEL, body: { kind: r.pending.kind === "recovery" ? 2 : 1, proposalId: r.pending.id || ZERO32 }, codeText: box.value, usePasskey: !hasContact, lane: API.LANE.SAFETY, record: { kind: "stopped", by: hasContact ? "your recovery code" : `${d.dev} and your recovery code` } })) {
        if (r.pending.kind !== "recovery") await rulesStopped(S, w.address);
        A.go("/wallet");
      }
    } })), back()];
}

// A fresh held transaction's txId is the hash of its header and body, not
// its signatures: one made again after a cancel (the same number, never
// used, and the same window) has the cancelled one's txId, which the node
// won't hold again. Its window end moves a second earlier, before anything
// is signed, until its txId is new here (this page's done or cancelled
// held transactions). The moved end is the one signed, held and shown.
const FRESH_TRIES = 10;
async function freshHeldDraft(S, address, req, draft) {
  let d = await draft(req);
  for (let i = 0; i < FRESH_TRIES && heldUsedHere(S, address, d.txId) && Number(req.expiresAt) - 1000 > Number(req.notBefore || 0); i++) {
    req = { ...req, expiresAt: Number(req.expiresAt) - 1000 };
    d = await draft(req);
  }
  return d;
}
function heldUsedHere(S, address, txId) {
  const is = (y) => !!y && lc(y) === lc(txId);
  const of = (m) => !!m && ((m.doneHeld || []).some(is) || (m.held || []).some((x) => x && is(x.txId) && x.cancelled));
  const stored = API.storedMemory();
  return of(API.walletOf(st(S).mem, address)) || of(stored && API.walletOf(stored, address));
}
// A fresh hold's answer as the held entry's flags. already_cancelled (the
// node cancelled this txId before, from another page or browser): never
// the node's; this page sends it at its time, while this computer is on.
// already_sent: the node's.
const freshHoldFlags = (r) => (r.cancelled ? { byNode: false, noRoute: true } : { byNode: !!r.byNode });
// The phone's one stop a month (soloStop, two signers only): signed now by
// this computer alone, for the recovery's last day, on a lane of its own
// among 0 to 7, and sent then (DESIGN 12:22).
async function soloStop(S, A, w, r, solo) {
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const P = everydaySigner(mem);
  if (!P) return say(S, A, true, tr("This computer has no passkey for this wallet."));
  try {
    const d = await freshHeldDraft(S, w.address, API.draftRequest({ op: API.OP.POLICY_CANCEL, wallet: w.address, signer: P, lane: API.LANE.SOLO_STOP, notBefore: solo.stopAt, expiresAt: solo.until,
      body: { kind: 2, proposalId: r.pending.id || ZERO32 } }), (q) => draftFor(S, q));
    const [sigs] = await API.approveDrafts([d], [{ signer: P }]);
    const submit = { unsigned: d.unsigned, signatures: sigs };
    const held = solo.stopAt - now() <= API.HOLD_MOST_MS ? await API.holdPayment({ submit, txId: d.txId, notBeforeMs: solo.stopAt }) : { byNode: false, later: true };
    const until = Number(d.typedData.message.header.expiresAt);
    // the recovery's own time, kept with the stop: its end may have moved
    // earlier (freshHeldDraft), so the time is never worked out from it
    const next = API.upsertWallet(st(S).mem, { ...mem, held: [...(mem.held || []), { submit, sendAt: solo.stopAt, until, recoveryAt: r.pending.appliesAtMs, txId: d.txId, kind: "stop", ...freshHoldFlags(held), ...(held.sent ? { lastState: "sent" } : {}) }],
      activity: [{ kind: "stopped", by: "this computer alone", txId: d.txId, at: now(), sendAt: solo.stopAt }, ...(mem.activity || [])] });
    st(S).mem = next;
    await API.saveMemory(S, next);
    say(S, A, false, W.soloStopWords(solo.stopAt, solo.earliestNext, { byNode: !!held.byNode }, W.devOf(mem)));
  } catch (e) {
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
}

// ---------------------------------------------------------------- the daily limit (Part C 4.4)
function limitPage(S, A, w) {
  const r = readOf(S, w.address) || {};
  if (!r.policy) return [h("p.loading", tr("Reading your wallet…"))];
  const F = st(S).flow.limit || (st(S).flow.limit = { amt: "" });
  const cur = BigInt(r.policy.dailyLimit);
  const inp = h("input.input#wllimit", { type: "text", inputmode: "decimal", value: F.amt, "aria-label": tr("New daily limit") });
  inp.addEventListener("input", () => { F.amt = inp.value; });
  const box = codeBox("wllimitcode");
  const typed = parseAmount(F.amt);
  return [...head(tr("Your daily limit"), tr`${W.num(cur)} a day now. Lower it: happens at once. Raise it: happens in 2 days, unless it's stopped.`), msgLine(S),
    h("label.field.mt16", { for: "wllimit" }, h("span", tr`New limit, in ${W.CUR} a day`)), inp, h("p.small.mt12", tr("Type your recovery code.")), box,
    afterBlock(afterLines(API.walletOf(API.ownMemory(), w.address), r.policy, { dailyLimit: typed.problem ? null : typed.units })),
    approveFor(S, w, "this change"),
    h("div.btns.mt12", btn(tr("Approve"), { on: async () => {
      const a = parseAmount(F.amt);
      if (a.problem) return say(S, A, true, a.problem);
      const codeAddr = codeAddressOf(box.value);
      if (!codeAddr) return say(S, A, true, W.SIGNUP.typedWrong);
      // the rules as this tab writes them, over keys this browser knows (E33)
      const got = rulesFor(w.address, r, codeAddr, ["everyday", "backup", "contact"]);
      if (got.words) return say(S, A, true, got.words);
      const pol = got.t.make({ dailyLimit: a.units });
      const raise = a.units > cur;
      const at = now() + R.POLICY_DELAY_MS;
      if (await change(S, A, w, { op: API.OP.POLICY_SET, opVersion: 2, body: pol, codeText: box.value, record: { kind: "limit", raise, limit: a.units.toString(), at } })) {
        await rulesWritten(S, w.address, { ...valuesOf(got.t), limit: a.units }, raise ? at : now(), valuesOf(got.t));
        A.go("/wallet");
      }
    } })), back()];
}

// ---------------------------------------------------------------- a recovery contact (Part C 4.2)
// Alice asks; Ben answers with a code; Alice approves. Ben's key must sign
// the very change that adds him (NEW_SIGNER), so his app drafts it for
// Alice's wallet and signs first; Alice's app drafts the same request again
// at its node, checks it is the same change, and adds this computer's and
// the code's approvals. Codes are base64url JSON, passed by any messenger.
export const encodeAsk = (o) => PK.b64url(new TextEncoder().encode(JSON.stringify(o)));
export function decodeAsk(text) {
  const t = String(text || "").trim().replace(/^.*#/, "").replace(/-/g, "+").replace(/_/g, "/");
  try { return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(t + "===".slice((t.length + 3) % 4)), (c) => c.charCodeAt(0)))); } catch (_) { return null; }
}
function contactPage(S, A, w) {
  const F = st(S).flow.contact || (st(S).flow.contact = { name: "", answer: "" });
  const r = readOf(S, w.address) || {};
  const mem0 = API.walletOf(st(S).mem, w.address) || w;
  const P0 = everydayKey(mem0);
  // built when copied too, so a name typed a moment ago is in it
  const linkOf = () => { const fr = !w.handle && API.nameOk(F.from || "") ? F.from : null; return `${location.origin}/wallet/join#${encodeAsk({ v: 1, ask: "contact", wallet: lc(w.address), handle: w.handle, name: F.name || null, kt: P0 ? P0.keyType : 6, ka: P0 ? lc(P0.keyAddress) : null, ...(fr ? { from: fr } : {}) })}`; };
  const link = linkOf();
  if (!F.answer && location.hash) { const a = decodeAsk(location.hash); if (a && a.ask === "contact-yes") F.answer = location.hash.slice(1); }
  const kids = [...head(tr("Add a recovery contact"), W.contactAsk(F.name || null, W.devOf(API.walletOf(st(S).mem, w.address) || w))), msgLine(S)];
  const nm = h("input.input#wlcname", { type: "text", value: F.name, "aria-label": tr("Their name") });
  nm.addEventListener("input", () => { F.name = nm.value.trim(); });
  kids.push(h("label.field.mt16", { for: "wlcname" }, h("span", tr("Their name, as you call them"))), nm);
  // no at-name: the link says who it's from, in her own words (E2), and
  // there's no link until that's typed (M3)
  const ready = () => !!w.handle || API.nameOk(F.from || "");
  const linkBox = h("input.input.linkin", { type: "text", readonly: "", value: ready() ? link : "", onfocus: (e) => e.currentTarget.select() });
  const copy = btn(tr("Copy the link"), { cls: "btn-ghost btn-sm", icon: "copy", disabled: !ready(), on: async () => { if (!ready()) return; A.flash((await copyText(linkOf())) ? tr("Copied.") : tr("Couldn't copy here. Select the link and copy it.")); } });
  const first = h("p.cap.mt4.wlnamefirst", ready() ? "" : W.nameFirst(F.name || null));
  const fill = () => {
    const ok = ready();
    linkBox.value = ok ? linkOf() : "";
    if (ok) linkBox.removeAttribute("value"); else linkBox.setAttribute("value", "");
    copy.disabled = !ok;
    if (ok) copy.removeAttribute("disabled"); else copy.setAttribute("disabled", "");
    first.textContent = ok ? "" : W.nameFirst(F.name || null);
  };
  nm.addEventListener("input", fill);
  if (!w.handle) {
    const me = h("input.input#wlcfrom", { type: "text", value: F.from || "", maxlength: "40", "aria-label": W.myNameAsk(F.name || null) });
    me.addEventListener("input", () => { F.from = me.value.trim(); fill(); });
    kids.push(h("label.field.mt16", { for: "wlcfrom" }, h("span", W.myNameAsk(F.name || null))), me);
  }
  kids.push(h("p.small.mt16", tr("Send them this link. They open it in their 6529 app, approve, and send you back a reply link.")), linkBox,
    h("div.btns.mt8", copy), w.handle ? null : first);
  const ans = h("textarea.input#wlanswer", { rows: "3", "aria-label": tr("Their reply link") });
  ans.value = F.answer;
  ans.addEventListener("input", () => { F.answer = ans.value; });
  const box = codeBox("wlccode");
  kids.push(h("label.field.mt16", { for: "wlanswer" }, h("span", tr("Their reply link"))), ans, h("p.small.mt12", W.addSignerReview(F.name || null, now() + R.POLICY_DELAY_MS)), h("p.small.mt12", tr("Type your recovery code.")), box,
    afterBlock(afterLines(API.walletOf(API.ownMemory(), w.address), r.policy, { contact: { name: F.name || null } })),
    approveFor(S, w, "this change"),
    h("div.btns.mt12", btn(tr("Approve"), { on: () => finishContact(S, A, w, r, F, box.value) })), back());
  return kids;
}
async function finishContact(S, A, w, r, F, codeText) {
  const ans = decodeAsk(F.answer);
  if (!ans || ans.ask !== "contact-yes" || lc(ans.req && ans.req.signer) !== lc(w.address)) return say(S, A, true, tr("That isn't a reply to this wallet's request. Ask them to open your link again."));
  // The change must be exactly: today's rules, as this tab writes them over
  // keys this browser knows (E33), with them added as a contact.
  const codeAddr = codeAddressOf(codeText);
  if (!codeAddr) return say(S, A, true, W.SIGNUP.typedWrong);
  const got = rulesFor(w.address, r, codeAddr, ["everyday", "backup"], { fresh: true, contacts: true });
  if (got.words) return say(S, A, true, got.words);
  const t = got.t;
  const want = R.defaultPolicy(t.everyday, t.backup, ans.contact.keyAddress, { dailyLimit: t.limit, days: t.days });
  if (JSON.stringify(ans.req.body) !== JSON.stringify(want)) return say(S, A, true, tr("Their reply link asks for a different change from adding them. Nothing was sent."));
  const mem = API.walletOf(st(S).mem, w.address) || w;
  // this wallet's everyday signer: this computer's passkey, or MetaMask
  const P = everydaySigner(mem);
  if (!P) return say(S, A, true, tr("This computer has no passkey for this wallet. Add the contact from the computer this wallet pays from."));
  if (!replyFits(ans.req, P)) return say(S, A, true, tr("Their reply link was made for another signer of this wallet. Send them your link again. Nothing was sent."));
  if (!replyAsks(ans.req, w.address, t.backup, ans.contact.keyAddress)) return say(S, A, true, tr("Their reply link asks for a different change from adding them. Nothing was sent."));
  let code;
  try { code = API.codeSigner(PK.parseRecoveryCode(codeText)); } catch (_) { return say(S, A, true, W.SIGNUP.typedWrong); }
  try {
    const d = await draftFor(S, ans.req);
    if (lc(d.txId) !== lc(ans.txId)) throw saying("The change prepared here isn't the one they approved. Ask them for a new reply link. Nothing was sent.");
    const contactSig = ans.sig;
    PK.verify6(API.fromHex(API.idOf(d)), API.fromHex(contactSig.sig), API.fromHex(contactSig.proof));
    const [mine] = await API.approveDrafts([d], [{ signer: P, cosigners: [code], newSigners: [] }]);
    code.code.forget();
    const sigs = [...mine, { role: API.ROLE.NEW_SIGNER, keyType: contactSig.keyType, sig: contactSig.sig, proof: contactSig.proof }];
    const [res] = await API.submitAll([d], [sigs]);
    if (!res.ok && !res.lost) throw res.error;
    const at = now() + R.POLICY_DELAY_MS;
    // the whole signer set is now this browser's own record: the contact
    // it replaces until the change applies, the new one from then
    const next = API.upsertWallet(st(S).mem, { ...withRules(mem, { limit: t.limit, days: R.DEFAULT_RECOVERY_DAYS, solo: R.SOLO_NONE, kind: R.HELPER }, at, valuesOf(t)), signers: [...(mem.signers || []).map((x) => (x && x.contact && !x.until ? { ...x, until: at } : x)), { keyType: 6, keyAddress: ans.contact.keyAddress, label: F.name || "Your recovery contact", contact: true, from: at }],
      activity: [{ kind: "signer-added", name: F.name || "Your recovery contact", at, txId: d.txId }, ...(mem.activity || [])] });
    st(S).mem = next;
    await API.saveMemory(S, next);
    st(S).flow.contact = null;
    say(S, A, false, W.addSignerReview(F.name || "Your recovery contact", at));
    A.go("/wallet");
  } catch (e) {
    code.code.forget();
    say(S, A, true, FAIL_WORDS(e, W.devOf(mem)), API.refusalDetail(e));
  }
}
// Alice's side: the reply was drafted for this wallet's everyday signer
// (its kind and its key), so that signer can approve the same transaction.
export const replyFits = (req, P) => !!(req && P) && Number(req.keyType) === P.keyType && lc(req.member || req.signer) === lc(P.keyAddress);
// And it is the change this page's link asked for (contactRequest), not
// only in its body: the wallet's rules at opVersion 2, for this wallet
// itself (no identity), on the everyday lane, the recovery code
// co-signing and the contact the one new signer. The rest (its nonce,
// window and limits) is checked in its draft.
export function replyAsks(req, wallet, backup, contact) {
  const one = (list, a, kt) => Array.isArray(list) && list.length === 1 && !!list[0] && lc(list[0].signer) === lc(a) && Number(list[0].keyType) === kt;
  return !!req && Number(req.opType) === API.OP.POLICY_SET && Number(req.opVersion) === 2 && (req.principal === null || req.principal === undefined)
    && Number(req.nonceLane) === API.LANE.EVERYDAY && lc(req.signer) === lc(wallet) && one(req.cosigners, backup, 5) && one(req.newSigners, contact, 6);
}
// Ben's request: Alice's rules with him added as her contact, signed by her
// everyday signer of the kind her link names (MetaMask: 1; else a passkey)
// and her code, with his passkey as the new signer.
export function contactRequest(ask, policy, me, t) {
  const roles = R.rolesOf(policy);
  const body = R.defaultPolicy(roles.everyday.map((x) => x.address), roles.backup[0].address, me.keyAddress, { dailyLimit: BigInt(policy.dailyLimit), days: policy.recoveryDelayDays });
  const ev = roles.everyday.find((m) => ask.ka && lc(m.address) === lc(ask.ka)) || roles.everyday[0];
  const P = { keyType: Number(ask.kt) === 1 ? 1 : 6, keyAddress: ev.address };
  const B = { keyType: 5, keyAddress: roles.backup[0].address };
  return API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: ask.wallet, signer: P, cosigners: [B], newSigners: [me], lane: API.LANE.EVERYDAY, notBefore: t - 60000, expiresAt: t + 23 * 3_600_000, body });
}
// Ben's side: he opens Alice's link in his own app.
function joinPage(S, A) {
  const ask = decodeAsk(location.hash);
  if (ask && ask.ask === "cosign") return cosignPage(S, A, ask);
  if (!ask || ask.ask !== "contact") return [...head(tr("This link isn't a 6529 request")), h("p.lede", tr("Ask the person who sent it for a new one."))];
  const from = !ask.handle && API.nameOk(ask.from || "") ? ask.from : null;
  const owner = ask.handle ? `@${displayHandle(ask.handle)}` : from || "Someone";
  const F = st(S).flow.join || (st(S).flow.join = {});
  const kids = [...head(tr`${ask.handle || !from ? owner : `'${from}'`} asks for your help`, W.contactInvite(owner)), from ? h("p.small.bad", W.contactClaim(from)) : null,
    /^0x[0-9a-fA-F]{40}$/.test(String(ask.wallet || "")) ? h("p.small.mt8", h("span", tr("Their wallet: ")), h("span.mono", W.groupedCase(ask.wallet))) : null, msgLine(S)];
  if (F.answer) {
    kids.push(h("p.small", tr`Send this reply link back to ${owner}. Your approval counts once ${owner} approves too.`), h("textarea.input", { rows: "4", readonly: "" }, F.answer),
      h("div.btns.mt8", btn(tr("Copy the reply link"), { cls: "btn-ghost btn-sm", icon: "copy", on: async () => A.flash((await copyText(F.answer)) ? tr("Copied.") : tr("Couldn't copy here. Select the reply link and copy it.")) })));
    return kids;
  }
  if (!ask.handle) {
    const who = h("input.input#wljoinwho", { type: "text", value: F.who || "", maxlength: "40", "aria-label": W.WHO_IS_THIS });
    who.addEventListener("input", () => { F.who = who.value.trim(); });
    who.addEventListener("change", () => A.rerender());
    kids.push(h("label.field.mt16", { for: "wljoinwho" }, h("span", W.WHO_IS_THIS)), who, h("p.cap.mt4", W.WHO_IS_THIS_HINT));
  }
  kids.push(passkeyPlace(S, A, "/wallet/join" + location.hash) || h("div.btns.mt20", btn(tr("Decline"), { cls: "btn-ghost", href: "/" }), btn(F.busy ? tr("Approving…") : tr("Approve"), { busy: F.busy, disabled: F.busy, on: () => answerContact(S, A, ask, owner) })));
  const mine = current(S);
  const own = mine && (mine.signers || []).find((x) => x.keyType === 6);
  kids.push(approveLine(pf(), own ? mine.handle : null, `${owner}'s change`, own ? null : W.contactPasskeyName(ask.handle ? owner : null)));
  return kids;
}
async function answerContact(S, A, ask, owner) {
  const F = st(S).flow.join;
  if (!ask.handle && !API.nameOk(F.who || "")) return say(S, A, true, tr("Type your own name for them first."));
  F.busy = true; say(S, A, false, null);
  try {
    // His own passkey: this computer's wallet passkey if he has one, else a new one for this.
    const mine = current(S);
    let kept = mine && (mine.signers || []).find((x) => x.keyType === 6);
    const made = !kept;
    if (!kept) {
      const pk = await PK.createPasskey({ handle: (mine && mine.handle) || "contact", userName: W.contactPasskeyName(ask.handle ? `@${ask.handle}` : null) });
      kept = API.keepPasskey(pk, "This computer");
    }
    const r = await API.readWallet(ask.wallet);
    if (!r.policy) throw saying(`This app can't read ${owner}'s wallet yet. Try again in a minute.`);
    const me = API.passkeySigner(kept);
    const req = contactRequest(ask, r.policy, me, Date.now());
    const first = await draftFor(S, req);
    const fixed = pinned(req, first);
    const d = await draftFor(S, fixed);
    if (lc(d.txId) !== lc(first.txId)) throw saying("This app prepares a different change each time, so the other app couldn't check it.");
    const [sig] = await PK.approve(me.passkey, [API.idOf(d)]);
    F.answer = `${location.origin}/wallet/contact#` + encodeAsk({ v: 1, ask: "contact-yes", req: fixed, txId: d.txId, contact: { keyType: 6, keyAddress: kept.keyAddress }, sig: { keyType: 6, sig: sig.sig, proof: sig.proof } });
    const helps = [...(st(S).mem.helps || []).filter((x) => lc(x.wallet) !== lc(ask.wallet)), { wallet: lc(ask.wallet), handle: ask.handle || null, name: ask.handle ? null : F.who || null, agreedMs: now(), keyAddress: kept.keyAddress, passkey: made ? kept : null }];
    st(S).mem = { ...st(S).mem, helps };
    await API.saveMemory(S, st(S).mem);
  } catch (e) {
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
  F.busy = false;
  A.rerender();
}

// Someone's request for this computer's approval (the contact's side of a
// recovery): re-drafted at this computer's own node, checked to be the same
// transaction, shown in this page's own words, then signed and sent with the
// signatures it carries.
function cosignPage(S, A, ask) {
  const F = st(S).flow.cosign || (st(S).flow.cosign = {});
  const wallet = lc(ask.req && ask.req.signer);
  // this computer's own name for them, never the link's text (E2)
  const owner = W.helpedName((st(S).mem.helps || []).find((x) => lc(x.wallet) === wallet)) || null;
  if (F.done) return [...head(tr("Sent"), F.done)];
  if (F.cur === undefined && wallet) { F.cur = null; API.readWallet(wallet).then((r) => { F.cur = r.policy || false; A.rerender(); }); }
  const title = owner ? tr`${owner} asks for your approval` : tr("A request for your approval");
  if (!F.cur) return [...head(title), h("p.loading", F.cur === false ? tr("This app can't read their wallet yet, so it can't say what the request does.") : tr("Reading their wallet…"))];
  const notHere = cosignNotHere(S, ask);
  if (notHere) return [...head(title), h("p.lede", notHere)];
  const words = W.cosignWords({ owner, cur: F.cur, req: ask.req });
  const clear = !/can't put it in words/.test(words) && cosignAsks(ask.req);
  return [...head(title, words), msgLine(S),
    clear ? passkeyPlace(S, A, "/wallet/join" + location.hash) || h("div.btns.mt20", btn(tr("Don't approve"), { cls: "btn-ghost", href: "/" }), btn(F.busy ? tr("Approving…") : tr("Approve"), { busy: F.busy, disabled: F.busy, on: () => cosign(S, A, ask) })) : null,
    approveLine(pf(), null, owner ? `${owner}'s change` : "this change", cosignPasskeyName(S, ask))];
}
// The name of the passkey a request for this computer's approval will use:
// this computer's wallet passkey, or the one it made to help that person.
function cosignPasskeyName(S, ask) {
  const need = lc(ask.need && ask.need.keyAddress);
  const mine = current(S);
  if (mine && (mine.signers || []).some((x) => x.keyType === 6 && lc(x.keyAddress) === need)) return mine.handle ? W.passkeyName(mine.handle) : null;
  const hp = (st(S).mem.helps || []).find((x) => x.passkey && lc(x.passkey.keyAddress) === need);
  return hp ? W.contactPasskeyName(hp.handle ? `@${hp.handle}` : null) : null;
}
const startersOf = (body) => { const out = []; for (let i = 0; i < 16; i++) if (Number(body.starters) & (1 << i)) out.push(i); return out; };
// The chain's order of a signature list: entry 0, the co-signers, the
// joiner, the new signers; each group ascending by key address.
export function signatureOrder(list) {
  const rank = (e) => (e.role === API.ROLE.SIGNER ? 0 : e.role === API.ROLE.COSIGNER ? 1 : e.role === API.ROLE.JOINER ? 2 : 3);
  return [...list].sort((a, b) => rank(a) - rank(b) || (lc(a.keyAddress || "") < lc(b.keyAddress || "") ? -1 : lc(a.keyAddress || "") > lc(b.keyAddress || "") ? 1 : 0));
}
// A request link this computer approves only as the Wallet tab makes them
// (recover, noCode, replaceCode): a recovery (RECOVERY_START at opVersion
// 2 on a safety lane) or a new recovery code (POLICY_SET at opVersion 2 on
// the everyday lane), for the wallet itself, never for an identity.
export function cosignAsks(req) {
  if (!req || (req.principal !== null && req.principal !== undefined) || Number(req.opVersion) !== 2) return false;
  const op = Number(req.opType), lane = Number(req.nonceLane);
  return (op === API.OP.RECOVERY_START && lane === API.LANE.SAFETY) || (op === API.OP.POLICY_SET && lane === API.LANE.EVERYDAY);
}
// A request for this computer's approval changes a wallet it agreed to
// help, never one of its own wallets: words saying why not, or null.
export const OWN_WALLET_ASK = "This request changes your own wallet. Nothing was approved.";
export const NOT_HELPED_ASK = "This request is for a wallet this computer hasn't agreed to help. Nothing was approved.";
function cosignNotHere(S, ask) {
  const wallet = lc(ask && ask.req && ask.req.signer);
  const own = [...(st(S).mem.wallets || []), ...(API.ownMemory().wallets || [])].some((x) => x && lc(x.address) === wallet);
  if (own) return OWN_WALLET_ASK;
  return helpedOf(S, wallet) ? null : NOT_HELPED_ASK;
}
async function cosign(S, A, ask) {
  const F = st(S).flow.cosign;
  const notHere = cosignNotHere(S, ask);
  if (notHere) return say(S, A, true, notHere);
  if (!cosignAsks(ask.req)) return say(S, A, true, tr("This link asks for a change this app doesn't approve. Nothing was approved."));
  const mine = [...((current(S) || {}).signers || []), ...(st(S).mem.helps || []).map((x) => x.passkey).filter(Boolean)].find((x) => x.keyType === 6 && lc(x.keyAddress) === lc(ask.need.keyAddress));
  if (!mine) return say(S, A, true, tr("This request is for another computer's passkey. Open it on the computer you approve with."));
  F.busy = true; say(S, A, false, null);
  try {
    const d = await draftFor(S, ask.req);
    if (lc(d.txId) !== lc(ask.txId)) throw saying("This app prepares a different change from the one in the link, so nothing was approved. Ask for a new link.");
    const id = API.fromHex(API.idOf(d));
    const theirs = ask.sigs.map((e) => {
      const at = e.keyType === 5 ? PK.verify5(id, API.fromHex(e.sig), API.fromHex(e.proof)) : e.keyType === 6 ? PK.verify6(id, API.fromHex(e.sig), API.fromHex(e.proof)).keyAddress : null;
      return { ...e, keyAddress: at };
    });
    const [me] = await PK.approve(API.passkeyOf(mine), [API.idOf(d)]);
    const list = signatureOrder([...theirs, { role: ask.need.role, keyType: 6, sig: me.sig, proof: me.proof, keyAddress: mine.keyAddress }]).map(({ keyAddress, ...e }) => e);
    const [res] = await API.submitAll([d], [list]);
    if (!res.ok && !res.lost) throw res.error;
    if (Number(ask.req.opType) === API.OP.RECOVERY_START) {
      const appliesAtMs = now() + R.recoveryDelayMs(F.cur, startersOf(ask.req.body));
      st(S).mem = { ...st(S).mem, helps: (st(S).mem.helps || []).map((x) => (lc(x.wallet) === lc(ask.req.signer) ? { ...x, approved: [...(x.approved || []), { txId: d.txId, appliesAtMs }] } : x)) };
      await API.saveMemory(S, st(S).mem);
    }
    F.done = `Thank you. It happens on ${W.when(now() + (Number(ask.req.opType) === API.OP.RECOVERY_START ? R.recoveryDelayMs(F.cur, startersOf(ask.req.body)) : R.POLICY_DELAY_MS))}, unless it's stopped.`;
  } catch (e) {
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
  F.busy = false;
  A.rerender();
}

// ---------------------------------------------------------------- losing things (Part C 5)
function lostPage(S, A, w) {
  // Its last step saves this computer's new passkey: in the app's window
  // the whole step opens in the browser, from its start
  if (inApp(S)) return [...head(tr("Get your wallet back")), msgLine(S), passkeyPlace(S, A, "/wallet/lost", "lost"), back()];
  const F = st(S).flow.lost || (st(S).flow.lost = {});
  if (!F.wallet && w) F.wallet = lc(w.address);
  if (!F.wallet) {
    const inp = h("input.input#wllostname", { type: "text", value: F.who || "", autocomplete: "off", spellcheck: "false", "aria-label": tr`Your ${W.AT}name or wallet address` });
    inp.addEventListener("input", () => { F.who = inp.value; });
    return [...head(tr("Get your wallet back"), tr`Type your ${W.AT}name, or your wallet's address from your recovery sheet. Spaces are fine.`), msgLine(S), inp,
      h("div.btns.mt12", btn(tr("Next"), { arrow: true, on: () => findLost(S, A) })), back("/wallet", "Back")];
  }
  const r = readOf(S, F.wallet) || {};
  if (!r.policy) return [...head(tr("Get your wallet back")), h("p.loading", r.known === false ? tr("This wallet has no signers to replace, so there's nothing to recover. If a wallet app holds it, use that wallet app.") : tr("Reading your wallet…")), back()];
  const roles = R.rolesOf(r.policy);
  const contact = roles.helper[0];
  const known = contact ? ((API.walletOf(st(S).mem, F.wallet) || {}).signers || []).find((x) => lc(x.keyAddress) === lc(contact.address)) : null;
  const cname = (known && known.label) || "your recovery contact";
  if (!F.handle) F.handle = (API.walletOf(st(S).mem, F.wallet) || {}).handle || (w && w.handle) || "";
  if (F.stolen === undefined) {
    return [...head(tr("Lost your computer?"), W.LOST_ASK), msgLine(S),
      h("div.btns.mt20", btn(tr("No"), { cls: "btn-ghost", on: () => { F.stolen = false; A.rerender(); } }), btn(tr("Yes, someone could"), { on: () => { F.stolen = true; A.rerender(); } })), back()];
  }
  if (F.stolen === false && pf() === "mac" && !F.notMac) {
    return [...head(tr("Lost your computer?"), W.MAC_COMES_BACK), msgLine(S),
      h("div.btns.mt20", btn(tr("Find my wallet"), { on: () => findWallet(S, A) }), btn(tr("It was a Windows computer"), { cls: "btn-ghost", on: () => { F.notMac = true; A.rerender(); } })), back()];
  }
  // without the code: a new one, written down and typed back before anything is made (SHOULD 8)
  if (F.noCode) return noCodePage(S, A, F, r, contact, cname);
  if (F.link) {
    return [...head(tr`Send this to ${cname}`, tr`${W.cap(cname)} opens it in their 6529 app and approves. Call them too, so they know it's you.`), msgLine(S),
      h("input.input.linkin", { type: "text", readonly: "", value: F.link, onfocus: (e) => e.currentTarget.select() }),
      h("div.btns.mt8", btn(tr("Copy the link"), { cls: "btn-ghost btn-sm", icon: "copy", on: async () => A.flash((await copyText(F.link)) ? tr("Copied.") : tr("Couldn't copy here. Select the link and copy it.")) })),
      h("p.small.mt12", tr`Once ${cname} approves, this computer takes over ${F.showNewCode ? 14 : 2} days later, unless it's stopped. ${W.RECEIVE_WHILE}`), autoLeftCard(S, A, F.wallet), back()];
  }
  const box = codeBox("wllost");
  const lead = F.stolen ? W.STOLEN_STEP : W.LOST_COMPUTER(!!contact);
  const kids = [...head(F.stolen ? tr("Your computer may be in someone's hands") : tr("Put this computer in its place"), lead), msgLine(S),
    F.stolen ? h("p.small.bad", W.STOLEN_MAC) : null,
    F.stolen ? h("p.small", W.STOLEN_AUTO) : null,
    passkeyPlace(S, A, "/wallet/lost"), h("p.small.mt12", tr("Type your recovery code.")), box,
    h("p.cap", "This computer will ask to save a new passkey, then your recovery code approves. " + W.RECEIVE_WHILE),
    afterBlock(recoveryLines(API.walletOf(API.ownMemory(), F.wallet), r.policy, contact ? cname : null)),
    approveLine(pf(), F.handle || null, "this recovery")];
  // The fast path (DESIGN B4): the code and the contact together, 2 days;
  // not for a stolen device, whose lock must go out with the recovery now.
  if (contact && !F.stolen) kids.push(h("div.btns.mt12", btn(tr`Use your recovery code and ask ${cname} (2 days)`, { on: () => recover(S, A, F, r, box.value, { withContact: contact, cname }) }), btn(tr("Use your recovery code alone (7 days)"), { cls: "btn-ghost", on: () => recover(S, A, F, r, box.value, {}) })));
  if (contact && !F.stolen) kids.push(h("p.cap.mt12", h("a", { href: "#", onclick: (e) => { e.preventDefault(); F.noCode = "show"; F.newRaw = PK.newRecoveryRaw(); A.rerender(); } }, tr`I don't have my recovery code: ask ${cname} alone (14 days)`)));
  else if (contact && F.stolen) kids.push(h("div.btns.mt12", btn(W.lockThenRecover(cname), { on: () => lockThenRecover(S, A, F, r, box.value, contact, cname) }), btn(tr("Use your recovery code alone (7 days)"), { cls: "btn-ghost", on: () => recover(S, A, F, r, box.value, { stolen: true }) })));
  else kids.push(h("div.btns.mt12", btn(tr("Use your recovery code"), { on: () => recover(S, A, F, r, box.value, { stolen: F.stolen }) })));
  kids.push(back());
  return kids;
}
// An at-name, or a wallet's address as the recovery sheet prints it (in
// groups of four): {address} or {handle}, else null.
export function whoOf(text, tests = true) {
  const t = String(text || "").trim();
  const bare = t.replace(/\s+/g, "");
  if (/^0x[0-9a-fA-F]{40}$/i.test(bare)) return checksumOk("0x" + bare.slice(2)) ? { address: lc(bare) } : { wrong: W.ADDRESS_WRONG };
  const hd = lookupHandle(t, tests);
  return hd ? { handle: hd } : null;
}
const WHO_WRONG = `That isn't an ${W.AT}name or a wallet address. An ${W.AT}name has 3 to 15 letters, digits or underscores; an address starts with 0x.`;
async function findLost(S, A) {
  const F = st(S).flow.lost;
  const who = whoOf(F.who, levelHandles(S.chain));
  if (!who) return say(S, A, true, levelHandles(S.chain) && /^@?t-/i.test(String(F.who || "").trim()) ? testHandleFormat() : WHO_WRONG);
  if (who.wrong) return say(S, A, true, who.wrong);
  if (who.address) { F.handle = ""; F.wallet = who.address; st(S).msg = null; st(S).reads[F.wallet] = await API.readWallet(F.wallet); return A.rerender(); }
  F.handle = who.handle;
  try {
    const v = await getJson(`${API.ID_API}/identities/by-handle/${F.handle}?at=head`);
    if (!matchesHandle(F.handle, v.data)) return say(S, A, true, tr("This validator didn't say who that is. Try again in a minute."));
    const ws = (v.data && v.data.wallets) || [];
    if (!ws.length) return say(S, A, true, `@${displayHandle(F.handle)} has no wallet yet.`);
    F.wallet = lc(ws[0]);
    st(S).msg = null;
    st(S).reads[F.wallet] = await API.readWallet(F.wallet);
    A.rerender();
  } catch (_) { say(S, A, true, `There's no @${displayHandle(F.handle)}.`); }
}
// A recovery draft pinned for a second app (DESIGN F5 notes 6): every field
// the txId depends on is given, so the contact's node drafts the same bytes.
// The limits are the signed header's, never the node's unsigned figures.
export function pinned(req, d) {
  const hd = d.typedData.message.header;
  return { ...req, nonce: String(hd.nonce), notBefore: String(hd.notBefore), expiresAt: String(hd.expiresAt), maxWork: String(hd.maxWork), maxFee: String(hd.maxFee) };
}
// A recovery started by the code (B alone: 7 days), or by the code and the
// contact (2 days: this page signs, the contact's app adds theirs and
// sends). The new rules carry this computer's new passkey, which signs as a
// new signer. For a stolen device it is ONE step: the recovery first, then
// the lock, so the lock lasts until the recovery is done.
// The typed code, when it is one of the wallet's signers: {code, member};
// else {words} (M1: a lower-case address carries no check, so the code is
// checked against the wallet before anything is made or signed).
export function codeFor(r, codeText) {
  let code;
  try { code = API.codeSigner(PK.parseRecoveryCode(codeText)); } catch (_) { return { words: W.SIGNUP.typedWrong }; }
  const member = R.rolesOf(r.policy).backup.find((x) => lc(x.address) === lc(code.keyAddress));
  if (!member) { code.code.forget(); return { words: W.CODE_NOT_THIS }; }
  return { code, member };
}
async function recover(S, A, F, r, codeText, o) {
  const got = codeFor(r, codeText);
  if (got.words) return say(S, A, true, got.words);
  const { code, member: bi } = got;
  const roles = R.rolesOf(r.policy);
  // The new rules carry on the contact the read names (E33): with the
  // contact starting it too, the chain takes it only with their signature
  // (its starters are its signers), so a contact the read made up can't
  // be carried on; by the code alone, only one this browser knows.
  const helper0 = roles.helper[0];
  if (helper0 && !o.withContact && !API.knownSigners(API.walletOf(API.ownMemory(), F.wallet)).some((x) => x.contact && lc(x.keyAddress) === lc(helper0.address))) {
    code.code.forget();
    return say(S, A, true, o.stolen ? UNKNOWN_CONTACT_STOLEN : UNKNOWN_CONTACT_RECOVERY);
  }
  let pk;
  try { pk = await PK.createPasskey({ handle: F.handle || "wallet", userName: F.handle ? null : "6529 wallet" }); } catch (e) { code.code.forget(); return say(S, A, true, e.kind === "cancelled" ? W.SIGNUP.cancelledSave : W.SIGNUP.noPasskeys); }
  const helper = roles.helper[0];
  // the limit this browser wrote (else the read's, never above the
  // default), the tab's own delay and contact kind: never the read's
  const lim = { dailyLimit: recoveryLimit(API.walletOf(API.ownMemory(), F.wallet), r.policy), days: R.DEFAULT_RECOVERY_DAYS };
  const policy = helper ? R.defaultPolicy([pk.keyAddress], code.keyAddress, helper.address, { ...lim, contactKind: R.HELPER }) : R.twoSignerPolicy([pk.keyAddress], code.keyAddress, lim);
  const newP = { keyType: 6, keyAddress: pk.keyAddress, rpId: pk.rpId, passkey: pk };
  const starters = o.withContact ? [bi.index, o.withContact.index] : [bi.index];
  const contactSigner = o.withContact ? { keyType: 6, keyAddress: o.withContact.address } : null;
  const steps = [{ op: API.OP.RECOVERY_START, opVersion: 2, lane: API.LANE.SAFETY, body: { ...policy, starters: starters.reduce((m, i) => m | (1 << i), 0) }, newSigners: [newP], cosigners: contactSigner ? [contactSigner] : [] }];
  if (o.stolen) steps.push({ op: API.OP.WALLET_LOCK, lane: API.LANE.SAFETY, body: { action: 1 }, newSigners: [], cosigners: [] });
  const ds = [], plans = [], reqs = [];
  try {
    let nonce;
    for (const stp of steps) {
      let req = API.draftRequest({ op: stp.op, opVersion: stp.opVersion || 1, wallet: F.wallet, signer: code, cosigners: stp.cosigners, newSigners: stp.newSigners, lane: stp.lane, nonce,
        expiresAt: o.withContact ? Date.now() + 23 * 3_600_000 : undefined, body: stp.body });
      let d = await draftFor(S, req);
      if (o.withContact) {
        req = pinned(req, d);
        const again = await draftFor(S, req);
        if (lc(again.txId) !== lc(d.txId)) throw saying("This app prepares a different change each time, so another app couldn't approve it. Use your recovery code alone.");
        d = again;
      }
      ds.push(d); reqs.push(req);
      plans.push({ signer: code, newSigners: stp.newSigners });
      nonce = (BigInt(d.typedData.message.header.nonce) + 1n).toString();
    }
    const sigs = await API.approveDrafts(ds, plans);
    // a computer in someone else's hands: the code also turns off
    // Auto-approve, after the lock (endAutoApprove)
    if (!o.stolen) code.code.forget();
    const mem = API.walletOf(st(S).mem, F.wallet) || { address: F.wallet, handle: F.handle };
    const delay = R.recoveryDelayMs(r.policy, starters);
    const knownContact = helper && API.knownSigners(API.walletOf(API.ownMemory(), F.wallet)).some((x) => x.contact && lc(x.keyAddress) === lc(helper.address));
    const base = { ...mem, handle: mem.handle || F.handle, signers: [API.keepPasskey(pk, "This computer"), { keyType: 5, keyAddress: code.keyAddress, label: "Recovery code" }, ...(mem.signers || []).filter((x) => x.contact)] };
    // its new rules are this browser's whole record when it knows each key
    const keep = !helper || knownContact ? withRules(base, { limit: lim.dailyLimit, days: R.DEFAULT_RECOVERY_DAYS, solo: helper ? R.SOLO_NONE : 0, kind: helper ? R.HELPER : null }, now() + delay) : base;
    if (o.withContact) {
      F.link = `${location.origin}/wallet/join#${encodeAsk({ v: 1, ask: "cosign", owner: F.handle ? "@" + displayHandle(F.handle) : (mem.handle ? "@" + displayHandle(mem.handle) : null), what: "recovery", delayMs: delay, req: reqs[0], txId: ds[0].txId, sigs: sigs[0], need: { role: API.ROLE.COSIGNER, keyAddress: lc(o.withContact.address) } })}`;
      // asked, not started: the contact's app sends it, until the link's end
      st(S).mem = API.upsertWallet(st(S).mem, { ...keep, activity: [{ kind: "recovery", by: `your recovery code and ${o.cname}`, what: "this computer replaces your old one", at: now() + delay, txId: ds[0].txId, state: "asked", sentAt: now(), until: Number(reqs[0].expiresAt), contact: o.cname }, ...(mem.activity || [])] });
      await API.saveMemory(S, st(S).mem);
      return A.rerender();
    }
    const out = await API.submitAll(ds, sigs);
    const bad = out.find((x) => !x.ok && !x.lost);
    if (bad) throw bad.error;
    const ended = o.stolen ? await endAutoApprove(S, F.wallet, code) : null;
    code.code.forget();
    if (ended) st(S).flow.autoLeft = ended.left ? { wallet: F.wallet, words: ended.left } : null;
    const at = now() + delay;
    st(S).mem = API.upsertWallet(st(S).mem, { ...keep, activity: [sentRec({ kind: "recovery", by: "your recovery code", what: "this computer replaces your old one", at, txId: ds[0].txId }), ...(o.stolen ? [{ state: "sent", sentAt: now(), kind: "lock", by: "your recovery code", txId: ds[1].txId, at: now() }] : []), ...(ended ? ended.recs : []), ...(mem.activity || [])] });
    await API.saveMemory(S, st(S).mem);
    st(S).flow.lost = null;
    say(S, A, false, confirmWords({ kind: "recovery", state: "sent" })[1] + (ended && ended.recs.length ? ` ${W.AUTO_SENT}` : ""));
    A.go("/wallet");
  } catch (e) {
    code.code.forget();
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
}

// Without the code: the contact alone starts the recovery (14 days). This
// computer's new passkey and a new recovery code, shown here to write down,
// sign as new signers; the contact's app signs as entry 0 and sends it.
function noCodePage(S, A, F, r, contact, cname) {
  const code = PK.recoveryCode(F.newRaw);
  if (F.noCode === "show") {
    return [...head(tr("Your new recovery code"), tr`${W.cap(cname)} starts the recovery; this computer and this new code take over 14 days after they approve. Write the code down and keep it at home.`), msgLine(S),
      h("ul.wlbullets", W.SIGNUP.codeBullets.map((x) => h("li", x))),
      h("div.wlcode", { "data-nocopy": "" }, PK.recoveryShown(code).split(" ").map((g) => h("span.wlgroup", g))), recoverySheet(code, F.handle, F.wallet),
      h("div.btns.mt16", btn(W.SIGNUP.print, { cls: "btn-ghost", icon: "out", on: printSheet }), btn(W.SIGNUP.written, { on: () => { F.noCode = "type"; A.rerender(); } })), back()];
  }
  const box = codeBox("wlnocode");
  return [...head(tr("Type your new recovery code"), W.SIGNUP.typeBack), msgLine(S), box, approveLine(pf(), F.handle || null, "this recovery"),
    h("div.btns.mt12", btn(tr("Next"), { on: () => {
      let raw;
      try { raw = PK.parseRecoveryCode(box.value); } catch (_) { return say(S, A, true, W.SIGNUP.typedWrong); }
      if (!raw.every((x, i) => x === F.newRaw[i])) return say(S, A, true, W.SIGNUP.typedWrong);
      noCode(S, A, F, r, contact, cname);
    } })), back()];
}
async function noCode(S, A, F, r, contact, cname) {
  let pk;
  try { pk = await PK.createPasskey({ handle: F.handle || "wallet", userName: F.handle ? null : "6529 wallet" }); } catch (e) { return say(S, A, true, e.kind === "cancelled" ? W.SIGNUP.cancelledSave : W.SIGNUP.noPasskeys); }
  const fresh = API.codeSigner(F.newRaw);
  const roles = R.rolesOf(r.policy);
  const lim = { dailyLimit: recoveryLimit(API.walletOf(API.ownMemory(), F.wallet), r.policy), days: R.DEFAULT_RECOVERY_DAYS };
  const policy = R.defaultPolicy([pk.keyAddress], fresh.keyAddress, contact.address, { ...lim, contactKind: R.HELPER });
  const newP = { keyType: 6, keyAddress: pk.keyAddress, rpId: pk.rpId, passkey: pk };
  const C6 = { keyType: 6, keyAddress: contact.address };
  try {
    let req = API.draftRequest({ op: API.OP.RECOVERY_START, opVersion: 2, wallet: F.wallet, signer: C6, newSigners: [newP, fresh], lane: API.LANE.SAFETY, expiresAt: Date.now() + 23 * 3_600_000,
      body: { ...policy, starters: 1 << contact.index } });
    let d = await draftFor(S, req);
    req = pinned(req, d);
    const again = await draftFor(S, req);
    if (lc(again.txId) !== lc(d.txId)) throw saying("This app prepares a different change each time, so another app couldn't approve it.");
    d = again;
    const sigs = await API.approveDrafts([d], [{ signer: newP, newSigners: [fresh] }]);
    fresh.code.forget();
    const mine = sigs[0].map((e) => (e.role === API.ROLE.SIGNER ? { ...e, role: API.ROLE.NEW_SIGNER } : e));
    F.link = `${location.origin}/wallet/join#${encodeAsk({ v: 1, ask: "cosign", owner: F.handle ? "@" + displayHandle(F.handle) : null, req, txId: d.txId, sigs: mine, need: { role: API.ROLE.SIGNER, keyAddress: lc(contact.address) } })}`;
    F.showNewCode = true;
    F.noCode = null;
    const mem = API.walletOf(st(S).mem, F.wallet) || { address: F.wallet, handle: F.handle };
    st(S).mem = API.upsertWallet(st(S).mem, { ...mem, handle: mem.handle || F.handle, signers: [API.keepPasskey(pk, "This computer"), { keyType: 5, keyAddress: fresh.keyAddress, label: "Recovery code" }, ...(mem.signers || []).filter((x) => x.contact)] });
    await API.saveMemory(S, st(S).mem);
    A.rerender();
  } catch (e) {
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
}

// A stolen computer, with a contact: lock now with the code (any one signer,
// at once), then the 2-day recovery with the contact. There is no solo stop
// to race with a contact, so the lock needn't wait for the recovery.
async function lockThenRecover(S, A, F, r, codeText, contact, cname) {
  const got = codeFor(r, codeText);
  if (got.words) return say(S, A, true, got.words);
  const { code } = got;
  let autoSent = false;
  try {
    const d = await draftFor(S, API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: F.wallet, signer: code, lane: API.LANE.SAFETY_LOCK, body: { action: 1 } }));
    const [sigs] = await API.approveDrafts([d], [{ signer: code }]);
    const [res] = await API.submitAll([d], [sigs]);
    if (!res.ok && !res.lost) throw res.error;
    // then the lost computer's Auto-approve, by the code alone: whatever
    // happens to it, the recovery goes on
    const ended = await endAutoApprove(S, F.wallet, code);
    st(S).flow.autoLeft = ended.left ? { wallet: F.wallet, words: ended.left } : null;
    autoSent = ended.recs.length > 0;
    const mem = API.walletOf(st(S).mem, F.wallet) || { address: F.wallet, handle: F.handle };
    st(S).mem = API.upsertWallet(st(S).mem, { ...mem, activity: [sentRec({ kind: "lock", by: "your recovery code", txId: d.txId, at: now() }), ...ended.recs, ...(mem.activity || [])] });
    await API.saveMemory(S, st(S).mem);
  } catch (e) {
    code.code.forget();
    return say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
  code.code.forget();
  say(S, A, false, tr`The lock is sent; it holds once a block on the 6529 network has it.${autoSent ? ` ${W.AUTO_SENT}` : ""} Now the recovery.`);
  return recover(S, A, F, r, codeText, { withContact: contact, cname });
}

// ---------------------------------------------------------------- Auto-approve, when a lost computer may be in someone else's hands
// The identity's Auto-approve keys, read fresh: {keys} (the route's data),
// {none} for a wallet in no identity (404 no_identity), {unusable} for an
// answer the page can't use, else ({failed}) no answer.
async function readGrants(wallet) {
  const ctl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctl ? setTimeout(() => ctl.abort(), 15_000) : null;
  try {
    const r = await fetch(`${API.WALLETS}/${lc(wallet)}/keys?at=head`, { credentials: "same-origin", cache: "no-store", ...(ctl ? { signal: ctl.signal } : {}) });
    const j = await r.json().catch(() => null);
    if (r.ok && j && j.data && Array.isArray(j.data.keys) && j.data.principalId) return { keys: j.data };
    if (r.status === 404 && j && j.error && j.error.code === "no_identity") return { none: true };
    return r.ok || r.status === 404 ? { unusable: true } : { failed: true };
  } catch (_) {
    return { failed: true };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
// Turns off every live Auto-approve grant of the wallet's identity, each
// signed by the recovery code alone (a revoke by one member, which the
// chain takes locked or not, and while a recovery waits). The chain doesn't
// record which computer made a grant, so all of them end. They go on a
// safety lane, where the lost computer's passkey alone can't take the
// number first, in the identity's own numbering: the first number is the
// node's, the next ones follow it, none from the lock's (which is the
// wallet's own). Never throws, and never stops what comes after it:
// {recs, the records of those sent; left, the words for what's still on,
// or null}.
async function endAutoApprove(S, wallet, code) {
  try {
    return await turnOffAll(S, wallet, code);
  } catch (e) {
    // an answer it can't read: nothing was sent
    return { recs: [], left: W.AUTO_UNCHECKED };
  }
}
async function turnOffAll(S, wallet, code) {
  const read = await readGrants(wallet);
  if (read.none) return { recs: [], left: null };
  if (read.failed) return { recs: [], left: W.AUTO_UNREAD };
  if (read.unusable) return { recs: [], left: W.AUTO_UNCHECKED };
  const live = W.autoApproveRows(read.keys, now());
  if (!live.length) return { recs: [], left: null };
  const titles = (n) => live.slice(n).map((g) => g.title);
  const ds = [];
  try {
    let nonce;
    for (const g of live) {
      const d = await draftFor(S, API.draftRequest({ op: API.OP.CAPABILITY_REVOKE, wallet, principal: read.keys.principalId, signer: code, lane: API.LANE.SAFETY, nonce,
        body: { grantId: g.grantId, expectedVersion: g.version || 0, p2pSeqCutoff: null } }));
      ds.push(d);
      nonce = (BigInt(d.typedData.message.header.nonce) + 1n).toString();
    }
  } catch (e) {
    return { recs: [], left: W.autoLeftWords(null, e && e.words, titles(0)) };
  }
  try {
    const sigs = await API.approveDrafts(ds, ds.map(() => ({ signer: code })));
    const out = await API.submitAll(ds, sigs);
    const sent = out.filter((x) => x.ok || x.lost);
    const bad = out.find((x) => !x.ok && !x.lost);
    const recs = sent.map((x) => sentRec({ kind: "autoapprove-ended", by: "your recovery code", txId: x.txId, at: now() }));
    return { recs, left: bad ? W.autoLeftWords(chainCodeOf(bad.error), bad.error && bad.error.words, titles(sent.length)) : null };
  } catch (e) {
    return { recs: [], left: W.autoLeftWords(chainCodeOf(e), e && e.words, titles(0)) };
  }
}
const chainCodeOf = (e) => { const m = /^(0x[0-9a-fA-F]{4})/.exec(String((e && ((e.data && e.data.error && e.data.error.message) || e.message)) || "")); return m ? m[1].toLowerCase() : null; };
// What's still on for `wallet`'s identity, and a retry with the recovery code.
function autoLeftCard(S, A, wallet) {
  const L = st(S).flow.autoLeft;
  if (!L || lc(L.wallet) !== lc(wallet)) return null;
  const box = codeBox("wlautocode");
  return h("div.card.mt12", h("p.small.m0", h("b", tr("Auto-approve is still on"))), h("p.small.mt8", L.words), h("p.small", tr("Type your recovery code.")), box,
    h("div.btns.mt8", btn(tr("Try again"), { cls: "btn-sm", on: () => retryAutoApprove(S, A, box.value) })));
}
async function retryAutoApprove(S, A, codeText) {
  const L = st(S).flow.autoLeft;
  if (!L) return;
  const r = readOf(S, L.wallet) || {};
  let code;
  if (r.policy) {
    const got = codeFor(r, codeText);
    if (got.words) return say(S, A, true, got.words);
    code = got.code;
  } else {
    try { code = API.codeSigner(PK.parseRecoveryCode(codeText)); } catch (_) { return say(S, A, true, W.SIGNUP.typedWrong); }
  }
  const ended = await endAutoApprove(S, L.wallet, code);
  code.code.forget();
  if (ended.recs.length) {
    const mem = API.walletOf(st(S).mem, L.wallet) || { address: L.wallet };
    st(S).mem = API.upsertWallet(st(S).mem, { ...mem, activity: [...ended.recs, ...(mem.activity || [])].slice(0, 50) });
    await API.saveMemory(S, st(S).mem);
  }
  st(S).flow.autoLeft = ended.left ? { wallet: L.wallet, words: ended.left } : null;
  if (ended.left) return say(S, A, true, ended.left);
  say(S, A, false, ended.recs.length ? tr("Turning off Auto-approve is sent. It's off once a block on the 6529 network has it.") : tr("Auto-approve is already off."));
}

// ---------------------------------------------------------------- the wallets this computer helps (Part C 4.2)
function helpCards(S, A) {
  return (st(S).mem.helps || []).map((hp) => {
    const r = readOf(S, hp.wallet) || {};
    const c = W.helpCard(hp, r, now());
    return h("div.card.wlcard.wl-help.mt16", h("p.small.m0", h("b", c.title)), h("p.small.mt8", c.words),
      c.address ? h("p.small.mt8", h("span", tr("Their wallet: ")), h("span.mono", c.address)) : null,
      c.canLock ? h("div.btns.mt12", btn(tr`Lock ${c.whose}`, { cls: "btn-ghost btn-sm", icon: "lock", on: () => helperLock(S, A, hp) })) : null);
  });
}
// A helper's lock: entry 0 is this computer's passkey, a member of their
// wallet (DESIGN B4: any one member locks; a helper's lock lapses in 7 days).
async function helperLock(S, A, hp) {
  const kept = hp.passkey || ((current(S) || {}).signers || []).find((x) => x.keyType === 6 && lc(x.keyAddress) === lc(hp.keyAddress));
  if (!kept) return say(S, A, true, tr("This computer's passkey for helping isn't here."));
  const P = API.passkeySigner(kept);
  try {
    const d = await draftFor(S, API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: hp.wallet, signer: P, lane: API.LANE.SAFETY, body: { action: 1 } }));
    const [sigs] = await API.approveDrafts([d], [{ signer: P }]);
    const [res] = await API.submitAll([d], [sigs]);
    if (!res.ok && !res.lost) throw res.error;
    say(S, A, false, tr`Sent. ${W.helpedName(hp)}'s wallet is locked once a block on the 6529 network has it; their card below says when.`);
  } catch (e) {
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
}

// ---------------------------------------------------------------- helping someone get back in, here (Part C 5.3)
// The test "lose the phone and the original app in one week": on a friend's
// computer, the person types their recovery code (used once, never kept);
// their new everyday signer is a security key they bought, their new backup
// a new recovery code printed here; the friend approves too when they are
// the recovery contact, so it applies in 2 days, else 7.
function helpPage(S, A) {
  const F = st(S).flow.help || (st(S).flow.help = {});
  const kids = [...head(tr("Help someone get their wallet back"), tr("They type their recovery code on this computer. It's used once and not kept. They'll need a security key to be their new everyday signer.")), msgLine(S)];
  // its last step saves their security key's passkey: in the app's window
  // the whole step opens in the browser, from its start, as Lost's does
  if (inApp(S)) return [...kids, passkeyPlace(S, A, "/wallet/help", "approve"), back()];
  if (!F.wallet) {
    const inp = h("input.input#wlhelpname", { type: "text", value: F.who || "", autocomplete: "off", spellcheck: "false", "aria-label": tr`Their ${W.AT}name or wallet address` });
    inp.addEventListener("input", () => { F.who = inp.value; });
    kids.push(h("label.field.mt16", { for: "wlhelpname" }, h("span", tr`Their ${W.AT}name, or their wallet's address from their recovery sheet`)), inp, h("div.btns.mt12", btn(tr("Next"), { arrow: true, on: () => findHelped(S, A) })));
    if (F.choices && F.choices.length) {
      kids.push(h("p.small.mt16", W.HELP_WHICH), ...F.choices.map((wa) => { const hp = helpedOf(S, wa); return hp ? h("div.btns.mt8", btn(`${W.helpedName(hp) || tr("Their wallet")}: ${W.groupedCase(wa)}`, { cls: "btn-ghost btn-sm", on: () => pickHelped(S, A, wa) })) : null; }));
    }
    kids.push(back());
    return kids;
  }
  const hp = helpedOf(S, F.wallet);
  if (!hp) { F.wallet = null; return [...kids, h("p.small.bad", W.HELP_ONLY_AGREED), back()]; }
  const r = readOf(S, F.wallet) || {};
  if (!r.policy) return [...kids, h("p.loading", tr("Reading their wallet…")), back()];
  if (F.done) return [...head(tr("Done"), F.done), h("p.small", tr("You typed your recovery code on someone else's computer. The new one replaces it."))];
  kids.push(h("p.small.mt12", W.helpAgreed(W.helpedName(hp), hp.agreedMs, F.wallet)), h("p.small.bad.mt8", W.CHECK_FIRST));
  const me = helperKeyOf(S, r);
  if (!F.raw) F.raw = PK.newRecoveryRaw();
  const code = PK.recoveryCode(F.raw);
  const box = codeBox("wlhelpold");
  kids.push(h("p.small.mt12", me ? tr(`You're their recovery contact, so with their code it takes 2 days.`) : tr("Their code alone puts the new signers in place in 7 days.")),
    h("p.small.mt12", tr("Their recovery code, typed from their paper:")), box,
    h("p.small.mt16", tr("Their new recovery code. They write it down now, or print it, and keep it at home:")),
    h("div.wlcode", { "data-nocopy": "" }, PK.recoveryShown(code).split(" ").map((g) => h("span.wlgroup", g))), recoverySheet(code, F.handle, F.wallet),
    h("div.btns.mt12", btn(W.SIGNUP.print, { cls: "btn-ghost", icon: "out", on: printSheet }), F.written ? null : btn(W.SIGNUP.written, { on: () => { F.written = true; A.rerender(); } })));
  if (!F.written) return [...kids, back()];
  // the new code typed back from their paper before anything is made (SHOULD 8)
  const newBox = codeBox("wlhelpnew");
  kids.push(h("p.small.mt16", tr("Their new recovery code, typed from the paper they just wrote:")), newBox,
    h("p.cap", tr("Next, their security key asks to save a passkey and to approve; then this computer approves for you.")),
    passkeyPlace(S, A, "/wallet/help") || h("div.btns.mt12", btn(F.busy ? tr("Approving…") : tr("Use their recovery code"), { busy: F.busy, disabled: F.busy, on: () => {
      let raw;
      try { raw = PK.parseRecoveryCode(newBox.value); } catch (_) { return say(S, A, true, tr("Their new code doesn't match. Check each group against their paper.")); }
      if (!raw.every((x, i) => x === F.raw[i])) return say(S, A, true, tr("Their new code doesn't match. Check each group against their paper."));
      helpRecover(S, A, r, box.value, me);
    } })), back());
  return kids;
}
// The wallet this computer agreed to help, by its address: else null.
export const helpedOf = (S, wallet) => (st(S).mem.helps || []).find((x) => lc(x.wallet) === lc(wallet)) || null;
async function findHelped(S, A) {
  const F = st(S).flow.help;
  const who = whoOf(F.who, levelHandles(S.chain));
  if (!who) return say(S, A, true, levelHandles(S.chain) && /^@?t-/i.test(String(F.who || "").trim()) ? testHandleFormat() : WHO_WRONG);
  if (who.wrong) return say(S, A, true, who.wrong);
  if (who.address) {
    if (!helpedOf(S, who.address)) return say(S, A, true, W.HELP_ONLY_AGREED);
    F.handle = ""; F.wallet = who.address; st(S).msg = null; st(S).reads[F.wallet] = await API.readWallet(F.wallet); return A.rerender();
  }
  F.handle = who.handle;
  try {
    const v = await getJson(`${API.ID_API}/identities/by-handle/${F.handle}?at=head`);
    if (!matchesHandle(F.handle, v.data)) return say(S, A, true, tr("This validator didn't say who that is. Try again in a minute."));
    const ws = (v.data && v.data.wallets) || [];
    if (!ws.length) return say(S, A, true, `@${displayHandle(F.handle)} has no wallet yet.`);
    // every wallet of the identity, matched against the wallets this
    // computer agreed to help: one goes on; several
    // are listed by this computer's own names for them
    const mine = helpedWallets(S, ws);
    if (!mine.length) return say(S, A, true, W.HELP_ONLY_AGREED);
    st(S).msg = null;
    if (mine.length > 1) { F.choices = mine.map((x) => lc(x.wallet)); return A.rerender(); }
    await pickHelped(S, A, mine[0].wallet);
  } catch (_) { say(S, A, true, `There's no @${displayHandle(F.handle)}.`); }
}
// The helps entries among `wallets`, in the identity's order.
export const helpedWallets = (S, wallets) => (wallets || []).map((x) => helpedOf(S, x)).filter(Boolean);
async function pickHelped(S, A, wallet) {
  const F = st(S).flow.help;
  F.choices = null;
  F.wallet = lc(wallet);
  st(S).reads[F.wallet] = await API.readWallet(F.wallet);
  A.rerender();
}
// This computer's passkey when it is one of the wallet's helpers.
function helperKeyOf(S, r) {
  const helpers = R.rolesOf(r.policy).helper;
  const mine = [...((current(S) || {}).signers || []), ...(st(S).mem.helps || []).map((x) => x.passkey).filter(Boolean)].filter((x) => x.keyType === 6);
  for (const hm of helpers) {
    const k = mine.find((x) => lc(x.keyAddress) === lc(hm.address));
    if (k) return { kept: k, index: hm.index, kind: hm.kind };
  }
  return null;
}
async function helpRecover(S, A, r, typed, me) {
  const F = st(S).flow.help;
  let old;
  try { old = API.codeSigner(PK.parseRecoveryCode(typed)); } catch (_) { return say(S, A, true, W.SIGNUP.typedWrong); }
  const roles = R.rolesOf(r.policy);
  const bi = roles.backup.find((x) => lc(x.address) === lc(old.keyAddress));
  if (!bi) { old.code.forget(); return say(S, A, true, tr("That's not this wallet's recovery code.")); }
  F.busy = true; A.rerender();
  let key;
  try { key = await PK.createPasskey({ handle: F.handle || "wallet", crossPlatform: true }); } catch (e) { old.code.forget(); F.busy = false; return say(S, A, true, e.kind === "cancelled" ? W.SIGNUP.cancelledSave : W.SIGNUP.noPasskeys); }
  const fresh = API.codeSigner(F.raw);
  const lim = { dailyLimit: recoveryLimit(null, r.policy), days: R.DEFAULT_RECOVERY_DAYS };
  const policy = me ? R.defaultPolicy([key.keyAddress], fresh.keyAddress, me.kept.keyAddress, { ...lim, contactKind: R.HELPER }) : R.twoSignerPolicy([key.keyAddress], fresh.keyAddress, lim);
  const starters = me ? [bi.index, me.index] : [bi.index];
  const K6 = { keyType: 6, keyAddress: key.keyAddress, rpId: key.rpId, passkey: key };
  const Fr = me ? API.passkeySigner(me.kept) : null;
  try {
    const d = await draftFor(S, API.draftRequest({ op: API.OP.RECOVERY_START, opVersion: 2, wallet: F.wallet, signer: old, cosigners: Fr ? [Fr] : [], newSigners: [K6, fresh], lane: API.LANE.SAFETY,
      body: { ...policy, starters: starters.reduce((m, i) => m | (1 << i), 0) } }));
    const [sigs] = await API.approveDrafts([d], [{ signer: old, cosigners: Fr ? [Fr] : [], newSigners: [K6, fresh] }]);
    old.code.forget(); fresh.code.forget();
    const [res] = await API.submitAll([d], [sigs]);
    if (!res.ok && !res.lost) throw res.error;
    F.raw = null;
    F.done = `Their security key and their new recovery code take over on ${W.when(now() + R.recoveryDelayMs(r.policy, starters))}, unless it's stopped. ${W.RECEIVE_WHILE}`;
  } catch (e) {
    old.code.forget(); fresh.code.forget();
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
  F.busy = false;
  A.rerender();
}

// ---------------------------------------------------------------- replacing a signer (Part C 4.3)
// A lost or stolen everyday device: the lost page. A lost recovery code:
// this computer and the contact put a new one in its place, after 2 days
// (the backup can stop it, and the old code is the backup until then).
function replacePage(S, A, w) {
  const r = readOf(S, w.address) || {};
  const F = st(S).flow.replace || (st(S).flow.replace = {});
  if (!r.policy) return [...head(tr("Replace a signer")), h("p.loading", tr("Reading your wallet…")), back()];
  const roles = R.rolesOf(r.policy);
  const contact = roles.helper[0];
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const known = contact ? (mem.signers || []).find((x) => lc(x.keyAddress) === lc(contact.address)) : null;
  const cname = (known && known.label) || "your recovery contact";
  if (!F.what) {
    return [...head(tr("Replace a signer"), tr("Which one did you lose?")), msgLine(S),
      h("div.btns.mt20", btn(tr("This computer"), { cls: "btn-ghost", href: "/wallet/lost" }), btn(tr("My recovery code"), { cls: "btn-ghost", on: () => { F.what = "code"; A.rerender(); } })), back()];
  }
  if (!contact) return [...head(tr("Replace your recovery code"), tr`Your recovery code is the only other signer, so nothing can replace it. ${W.devOf(mem).Dev} still pays up to your daily limit each day: move your money to a new wallet.`), back()];
  if (F.link) {
    return [...head(tr`Send this to ${cname}`, tr`${W.cap(cname)} opens it in their 6529 app and approves. Your new code works 2 days after that, unless it's stopped.`), msgLine(S),
      h("input.input.linkin", { type: "text", readonly: "", value: F.link, onfocus: (e) => e.currentTarget.select() }),
      h("div.btns.mt8", btn(tr("Copy the link"), { cls: "btn-ghost btn-sm", icon: "copy", on: async () => A.flash((await copyText(F.link)) ? tr("Copied.") : tr("Couldn't copy here. Select the link and copy it.")) })), back()];
  }
  if (!F.raw) F.raw = PK.newRecoveryRaw();
  const code = PK.recoveryCode(F.raw);
  if (!F.written) {
    return [...head(tr("Your new recovery code"), tr`${W.devOf(mem).Dev} and ${cname} put it in your old one's place. Write it down and keep it at home.`), msgLine(S),
      h("ul.wlbullets", W.SIGNUP.codeBullets.map((t) => h("li", t))),
      h("div.wlcode", { "data-nocopy": "" }, PK.recoveryShown(code).split(" ").map((g) => h("span.wlgroup", g))), recoverySheet(code, w.handle, w.address),
      h("div.btns.mt16", btn(W.SIGNUP.print, { cls: "btn-ghost", icon: "out", on: printSheet }), btn(W.SIGNUP.written, { on: () => { F.written = true; A.rerender(); } })), back()];
  }
  const box = codeBox("wlnewcode");
  return [...head(tr("Type your new recovery code"), W.SIGNUP.typeBack), msgLine(S), box,
    afterBlock(afterLines(API.walletOf(API.ownMemory(), w.address), r.policy, { newCode: true })), approveFor(S, w, "this change"),
    h("div.btns.mt12", btn(tr("Approve"), { on: () => replaceCode(S, A, w, r, box.value, contact, cname) })), back()];
}
async function replaceCode(S, A, w, r, typed, contact, cname) {
  const F = st(S).flow.replace;
  let raw;
  try { raw = PK.parseRecoveryCode(typed); } catch (_) { return say(S, A, true, W.SIGNUP.typedWrong); }
  if (!raw.every((x, i) => x === F.raw[i])) return say(S, A, true, W.SIGNUP.typedWrong);
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const P = everydaySigner(mem);
  if (!P) return say(S, A, true, tr("This computer has no passkey for this wallet."));
  // today's rules as this tab writes them, over keys this browser knows
  // (E33); the old code is dropped, so it needn't be one
  const got = rulesFor(w.address, r, null, ["everyday", "contact"], { codes: true });
  // re-adding the contact needs the code this flow replaces: so the words
  // send the person to the computer that knows the contact
  if (got.words) return say(S, A, true, got.words === UNKNOWN_CONTACT ? UNKNOWN_CONTACT_REPLACE : got.words);
  const t = got.t;
  if (!t.contact || t.contact.address !== lc(contact.address)) return say(S, A, true, UNKNOWN_CONTACT_REPLACE);
  const fresh = API.codeSigner(raw);
  const policy = R.defaultPolicy(t.everyday, fresh.keyAddress, t.contact.address, { dailyLimit: t.limit, days: t.days, contactKind: t.contact.kind });
  const C6 = { keyType: 6, keyAddress: contact.address };
  try {
    let req = API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: w.address, signer: P, cosigners: [C6], newSigners: [fresh], lane: API.LANE.EVERYDAY, expiresAt: Date.now() + 23 * 3_600_000, body: policy });
    let d = await draftFor(S, req);
    req = pinned(req, d);
    const again = await draftFor(S, req);
    if (lc(again.txId) !== lc(d.txId)) throw saying("This app prepares a different change each time, so another app couldn't approve it.");
    d = again;
    const [sigs] = await API.approveDrafts([d], [{ signer: P, newSigners: [fresh] }]);
    fresh.code.forget();
    F.link = `${location.origin}/wallet/join#${encodeAsk({ v: 1, ask: "cosign", owner: w.handle ? "@" + displayHandle(w.handle) : null, req, txId: d.txId, sigs, need: { role: API.ROLE.COSIGNER, keyAddress: lc(contact.address) } })}`;
    F.raw = null;
    const next = API.upsertWallet(st(S).mem, { ...withRules(mem, valuesOf(t), now(), valuesOf(t)), signers: [...(mem.signers || []).filter((x) => x.keyType !== 5), { keyType: 5, keyAddress: fresh.keyAddress, label: "Recovery code", from: now() + R.POLICY_DELAY_MS }],
      activity: [{ kind: "signer-added", name: "Your new recovery code", at: now() + R.POLICY_DELAY_MS, txId: d.txId }, ...(mem.activity || [])] });
    st(S).mem = next;
    await API.saveMemory(S, next);
    A.rerender();
  } catch (e) {
    fresh.code.forget();
    say(S, A, true, FAIL_WORDS(e), API.refusalDetail(e));
  }
}

// ---------------------------------------------------------------- devices (Part C 7)
function devicesPage(S, A, w) {
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const r = readOf(S, w.address) || {};
  const sig = r.policy ? W.signersOf(r.policy, mem) : { everyday: [], backup: [], helper: [] };
  const F = st(S).flow.dev || (st(S).flow.dev = {});
  const kids = [...head(tr("Your devices")), msgLine(S)];
  for (const d of W.deviceRows(r, mem, now())) {
    const row = [h("p.small.m0", h("b", d.title)), ...d.lines.map((l) => h("p.cap.m0", l))];
    if (d.removable) {
      if (F.remove === d.address) {
        const box = codeBox("wldevcode");
        row.push(h("p.small.mt12", W.removeAsk(d, W.devOf(mem))), h("p.small", tr("Type your recovery code.")), box,
          afterBlock(afterLines(API.walletOf(API.ownMemory(), w.address), r.policy, { removing: d.address })), approveFor(S, w, "these changes"),
          h("div.btns.mt8", btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { F.remove = null; A.rerender(); } }), btn(tr("Remove"), { cls: "btn-sm", danger: true, on: () => removeDevice(S, A, w, r, d, box.value) })));
      } else row.push(h("div.btns.mt8", btn(tr("Remove"), { cls: "btn-ghost btn-sm", on: () => { F.remove = d.address; A.rerender(); } })));
    }
    kids.push(h("div.card.mt12", row));
  }
  const keys = st(S).keys;
  for (const g of W.autoApproveRows(keys, now())) {
    kids.push(h("div.card.mt12", h("p.small.m0", h("b", g.title)), h("p.cap.m0", g.words),
      h("div.btns.mt8", btn(tr("End it"), { cls: "btn-ghost btn-sm", on: async () => {
        // any one signer, this computer alone (DESIGN B4: revoking is always possible)
        if (await change(S, A, w, { op: API.OP.CAPABILITY_REVOKE, principal: keys.principalId, body: { grantId: g.grantId, expectedVersion: g.version || 0, p2pSeqCutoff: null }, record: { kind: "autoapprove-ended" } })) say(S, A, false, confirmWords({ kind: "autoapprove-ended", state: "sent" })[1]);
      } }))));
  }
  const others = [...sig.backup.map((b) => (b.isCode ? "Recovery code (at home)" : b.name)), ...sig.helper.map((c) => `${c.name}, recovery contact`)];
  if (others.length) kids.push(h("div.card.mt12", h("p.small.m0", h("b", tr("Signers that aren't devices"))), h("p.cap.m0", others.join(" · "))));
  kids.push(back());
  return kids;
}
// Removing a device is one approval (DESIGN B5 "Batches"): the rules
// without it first (stricter, so at once, by this computer and the code),
// then the end of each Auto-approve it granted (any one signer: this
// computer alone).
// Without a contact the rules always name a solo stop: the device making
// the change, else the first (safety finding M1).
export function removalSteps(r, d, here = null) {
  const roles = R.rolesOf(r.policy);
  const keep = roles.everyday.map((x) => x.address).filter((a) => lc(a) !== lc(d.address));
  const o = { dailyLimit: BigInt(r.policy.dailyLimit), days: r.policy.recoveryDelayDays };
  const solo = Math.max(0, keep.findIndex((a) => lc(a) === lc(here || "")));
  const policy = roles.helper.length ? R.defaultPolicy(keep, roles.backup[0].address, roles.helper[0].address, { ...o, contactKind: roles.helper[0].kind }) : R.twoSignerPolicy(keep, roles.backup[0].address, { ...o, solo });
  return [{ op: API.OP.POLICY_SET, opVersion: 2, lane: API.LANE.EVERYDAY, body: policy },
    ...(d.grants || []).map((g) => ({ op: API.OP.CAPABILITY_REVOKE, lane: API.LANE.EVERYDAY, solo: true, principal: g.principalId || null, body: { grantId: g.grantId, expectedVersion: g.version || 0, p2pSeqCutoff: null } }))];
}
async function removeDevice(S, A, w, r, d, codeText) {
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const here = (mem.signers || []).find((x) => x.label === "This computer" && x.keyType === 6);
  // the rules without it, from today's rules as this tab writes them over
  // keys this browser knows (E33); the device removed needn't be one
  const codeAddr = codeAddressOf(codeText);
  if (!codeAddr) return say(S, A, true, W.SIGNUP.typedWrong);
  const got = rulesFor(w.address, r, codeAddr, ["backup", "contact"], { except: [d.address] });
  if (got.words) return say(S, A, true, got.words);
  if (!got.t.everyday.every((a, i) => a === lc(d.address) || got.t.known.everyday[i])) return say(S, A, true, UNKNOWN_SIGNER);
  const [first, ...rest] = removalSteps({ policy: got.t.template }, d, here && here.keyAddress);
  if (await change(S, A, w, { ...first, codeText, extra: rest, record: { kind: "signer-removed", name: d.title } })) {
    await rulesWritten(S, w.address, { ...valuesOf(got.t), solo: Number(first.body.soloStop) }, now(), valuesOf(got.t));
    st(S).flow.dev = null;
    say(S, A, false, confirmWords({ kind: "signer-removed", state: "sent" })[1]);
  }
}

// ---------------------------------------------------------------- records (Part C 8)
function activityPage(S, A, w) {
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const save = st(S).flow.saveRecipient;
  const kids = [...head(tr("Your wallet's transactions"))];
  if (save) {
    const nm = h("input.input#wlrname", { type: "text", "aria-label": tr("Their name") });
    kids.push(h("div.card.mt12", h("p.small.m0", tr("Save this wallet as a recipient?")), h("p.mono.small", W.grouped(save)), nm,
      h("div.btns.mt8", btn(tr("Not now"), { cls: "btn-ghost btn-sm", on: () => { st(S).flow.saveRecipient = null; A.rerender(); } }), btn(tr("Save"), { cls: "btn-sm", on: async () => {
        const next = API.upsertWallet(st(S).mem, { ...mem, recipients: [...(mem.recipients || []), { address: save, name: nm.value.trim() || null, source: "a payment you made", savedMs: now() }] });
        st(S).mem = next; st(S).flow.saveRecipient = null; await API.saveMemory(S, next); A.rerender();
      } }))));
  }
  const list = mem.activity || [];
  if (!list.length) kids.push(h("p.lede", tr("Nothing yet.")));
  const F = st(S).flow;
  if (F.heldList === undefined) { F.heldList = null; API.listHeld().then((l) => { F.heldList = l === undefined ? null : l; A.rerender(); }); }
  if (F.heldList) noteHeldStates(S, F.heldList);
  for (const a0 of list) {
    const x = (mem.held || []).find((y) => lc(y.txId) === lc(a0.txId));
    // a record in a block is paid, whatever its held entry says
    const hs = x && a0.state !== "in" ? W.heldState(x, F.heldList, now(), { noResend: resendBlocked(S, w.address, x), posted: pagePosted(S, w.address, x) }) : null;
    // sent by the node (its list, read here before walletReads has it): the
    // same record as heldReads makes. One this page is sending is recorded
    // when its send is answered (sendHeld), and reads as sent meanwhile.
    const a = x && hs && hs.sent && !x.sentByPage && x.kind !== "stop" && a0.kind === "payment" && !a0.state ? heldSent(S, w.address, a0.txId, { until: W.heldEnd(x), why: hs.why }) || a0 : a0;
    const shown = !a.state && x && hs && hs.sent && a.kind === "payment" ? { ...a, state: "sent", sentAt: now() } : a;
    // a record not yet in a block says only that, never what it would do
    const unconfirmed = shown.state && shown.state !== "in" ? confirmWords(shown, now(), heardOf(S), { locked: lockedOf(S, w.address), idOut: signupOut(mem), noRules: noRulesRead(readOf(S, w.address)) }) : null;
    kids.push(h("div.card.mt12", h("p.small.m0", unconfirmed ? unconfirmed[1] : hs && (!hs.sent || x.kind === "stop") ? hs.words : W.recordWords(a, { dev: W.devOf(mem) })),
      hs && (hs.cancel || hs.again) ? heldButtons(S, A, w, x, hs) : null,
      a.txId ? h("p.cap.m0", h("a", { href: `/chain/tx/${a.txId}`, "data-nav": "" }, tr("Details"))) : null));
  }
  kids.push(back());
  return kids;
}

// A held line's button. The solo stop's Cancel asks first: cancelling it
// lets a recovery someone else started go through.
function heldButtons(S, A, w, x, hs) {
  const F = st(S).flow;
  if (hs.again) return h("div.btns.mt8", btn(tr("Send now"), { cls: "btn-ghost btn-sm", on: () => sendAgain(S, A, w, x) }));
  if (x.kind !== "stop") return h("div.btns.mt8", btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => cancelHeldTx(S, A, w, x) }));
  if (F.askCancel !== x.txId) return h("div.btns.mt8", btn(tr("Cancel the stop"), { cls: "btn-ghost btn-sm", on: () => { F.askCancel = x.txId; A.rerender(); } }));
  return h("div.wlconfirm.mt8", { role: "alertdialog" }, h("p.small.bad.m0", W.cancelStopAsk(x)),
    h("div.btns.mt8", keepStop(S, A), btn(tr("Cancel the stop"), { cls: "btn-ghost btn-sm", on: () => { F.askCancel = null; cancelHeldTx(S, A, w, x); } })));
}
// "Keep the stop", the default: first, and focused.
function keepStop(S, A) {
  const b = btn(tr("Keep the stop"), { cls: "btn-sm", on: () => { st(S).flow.askCancel = null; A.rerender(); } });
  b.setAttribute("autofocus", "");
  setTimeout(() => { try { if (b.isConnected !== false && b.focus) b.focus(); } catch (_) { /* no focus here */ } }, 0);
  return b;
}
// What a cancel the node answers past waiting says.
export const CANCEL_TOO_LATE = {
  sending: "Too late: it's being sent now. This app is checking whether it went through.",
  already_sent: "Too late to cancel: it was sent already. This app is checking whether it went through.",
  already_refused: "Too late to cancel: it was sent and turned down. This app is checking with the 6529 network.",
  not_held: "It isn't waiting to be sent any more, so it may have been sent already. This app is checking with the 6529 network.",
  handing: "This app couldn't confirm the cancel, so it may still be sent at its time. This app is checking with the 6529 network.",
};
// A cancel is a cancel only when it is made before the payment was sent:
// the node's 200 for one it still held, or, for this page's own (no node
// holds it), no tab having tried to send it, as this browser's storage
// says at that moment. Else ("not found", "being sent now") it may have
// gone: "sent", and GET /tx decides.
async function cancelHeldTx(S, A, w, x) {
  const pay = x.kind === "payment";
  let viaNode = !!(x.byNode || x.asking || API.handingActive(x));
  let nodeHolds = !!x.byNode;
  // The intent is written first, before the stored copy is read or the
  // node asked: a tab handing it over (or sending it with Send now) at the
  // same moment writes first and reads second too, and stops on it.
  // Storage isn't promised to be read in order across tabs, so this
  // narrows the race to the moment between one tab's write and the
  // other's read without closing it; the node refusing to hold again what
  // it cancelled or sent is the second guard.
  x.cancelling = now();
  API.saveMemory(S, st(S).mem).catch(() => {});
  if (!viaNode) {
    // Storage that can't be read, or holds no record of this wallet: this
    // tab's own copy stands.
    const stored = API.storedMemory();
    const sw = stored && API.walletOf(stored, w.address);
    const f = sw ? (sw.held || []).find((y) => y && lc(y.txId) === lc(x.txId)) : x;
    if (f && (f.byNode || API.handingActive(f))) { viaNode = true; nodeHolds = !!f.byNode; }
    else if (!f || f.attempted || f.sentByPage || x.attempted || x.sentByPage) {
      if (pay) heldSent(S, w.address, x.txId, { why: "cancel", until: W.heldEnd(x) });
      return say(S, A, true, pay ? PAY_UNSURE.cancel : tr("Too late to cancel: it may have been sent already."));
    }
  }
  if (viaNode) {
    const handing = !nodeHolds;
    let r;
    try { r = await API.cancelHeld(x.txId); } catch (e) { return say(S, A, true, API.refusalWords(e)); }
    // A cancel only where the node confirms it cancelled the entry before
    // sending it: now (200), or before, from another page here (409
    // already_cancelled, which it answers only for an entry cancelled while
    // it still waited). Any other answer: it may have been sent, and GET
    // /tx decides.
    if (r !== "cancelled" && r !== "already_cancelled") {
      if (pay) heldSent(S, w.address, x.txId, { why: "cancel", until: W.heldEnd(x) });
      // one being handed over that the node doesn't hold: the hand-over may
      // still reach it, so it may still be sent at its time
      return say(S, A, true, handing && r === "not_held" ? CANCEL_TOO_LATE.handing : CANCEL_TOO_LATE[r] || CANCEL_TOO_LATE.not_held);
    }
    // The node's cancel stops the node's own copy only. One a page here
    // posted itself (this tab, or another: the stored copy) may still land:
    // it stays sent and its request paid, and GET /tx decides. The node's
    // cancel is asked first all the same, so its copy never goes out too.
    if (pagePosted(S, w.address, x)) {
      if (pay) heldSent(S, w.address, x.txId, { why: "cancel", until: W.heldEnd(x) });
      return say(S, A, true, pay ? PAY_UNSURE.cancel : tr("Too late to cancel: it may have been sent already."));
    }
  }
  x.cancelled = true;
  if (pay && cancelledRecord(S, w.address, x.txId)) unmarkRequest(S, w.address, x.txId, "cancelled");
  await API.saveMemory(S, st(S).mem);
  say(S, A, false, W.heldWords(x).cancelled);
}
// Whether a page here posted this held transaction's own signed copy: this
// tab (tried, sent, or sending), or another tab, read from the stored copy
// (its entry tried or sent, or `postedHeld`; for a payment from before
// `postedHeld`, an entry dropped as done whose stored record isn't
// cancelled). Storage that can't be read: this tab's own flags.
function pagePosted(S, address, x) {
  if (x.attempted || x.sentByPage || x.posting || API.resendActive(x)) return true;
  const stored = API.storedMemory();
  const sw = stored && API.walletOf(stored, address);
  if (!sw) return false;
  const is = (y) => !!y && lc(y) === lc(x.txId);
  const f = (sw.held || []).find((y) => y && is(y.txId));
  if (f) return !!(f.attempted || f.sentByPage || API.resendActive(f));
  if ((sw.postedHeld || []).some(is)) return true;
  const rec = (sw.activity || []).find((y) => y && is(y.txId));
  return x.kind === "payment" && (sw.doneHeld || []).some(is) && !(rec && rec.state === "cancelled");
}
// The node confirms it cancelled a held transaction before sending it (its
// list, or its answer to a hold): its request opens again only if no page
// here posted the same signed copy itself; one that did stays sent and
// paid, and GET /tx decides. True when it is cancelled here.
//
// No cancel of it began here (this tab, or another: the stored copy): it
// was cancelled from another place holding the same signed bytes (another
// browser with this wallet's passkey). A stop against a recovery is still
// sent: this page sends its own copy at its time, as for a fresh hold the
// node answers already_cancelled. A payment honours that cancel, and its
// words say where it came from.
function nodeCancelled(S, address, x) {
  const pay = x.kind === "payment";
  const begun = cancelBegunHere(S, address, x);
  if (pagePosted(S, address, x)) {
    if (pay) heldSent(S, address, x.txId, { ...(begun ? { why: "cancel" } : {}), until: W.heldEnd(x) });
    return false;
  }
  if (!begun && !pay) { x.selfSend = true; x.noRoute = true; return false; }
  x.cancelled = true;
  if (!begun) x.cancelledThere = true;
  if (pay && cancelledRecord(S, address, x.txId, { there: !begun })) unmarkRequest(S, address, x.txId, "cancelled");
  return true;
}
// Whether a cancel of this held transaction began here: this tab, or the
// stored copy (its intent or its cancel, or its entry done). Storage that
// can't be read: this tab's own copy.
function cancelBegunHere(S, address, x) {
  if (x.cancelled || Number(x.cancelling) > 0) return true;
  const stored = API.storedMemory();
  const sw = stored && API.walletOf(stored, address);
  if (!sw) return false;
  const is = (y) => !!y && lc(y) === lc(x.txId);
  const f = (sw.held || []).find((y) => y && is(y.txId));
  if (f) return !!f.cancelled || Number(f.cancelling) > 0;
  return (sw.doneHeld || []).some(is);
}
// A held payment the node (or this page, for its own) confirms it
// cancelled before sending: its record says so, over a "sent" an earlier
// unsure answer wrote, and GET /tx stops asking. A record a block has (in,
// or refused there) or one already settled stays as it is: the chain's
// answer stands, and its request's mark is left to it (false).
// `o.there`: cancelled from another place, not from this app.
function cancelledRecord(S, address, txId, o = {}) {
  const mem = API.walletOf(st(S).mem, address);
  const a = mem && (mem.activity || []).find((x) => x && x.kind === "payment" && x.txId && lc(x.txId) === lc(txId));
  if (!a) return true;
  if (a.state === "in" || a.state === "failed" || a.settled) return false;
  const { unsure, overAt, ...rest } = a;
  st(S).mem = API.upsertWallet(st(S).mem, { ...mem, activity: mem.activity.map((x) => (x === a ? { ...rest, state: "cancelled", ...(o.there ? { cancelledThere: true } : {}) } : x)) });
  return true;
}
async function sendAgain(S, A, w, x) {
  // Its intent is written first, then the stored copy read: a cancel in
  // another tab writes its intent first too (cancelHeldTx), and while this
  // one is open reads it as sent (pagePosted). One stopped by a cancel
  // closes its intent, so a Send now that sent nothing never counts as
  // sent; `attempted`, kept for good, is written only once it goes.
  x.resending = now();
  await API.saveMemory(S, st(S).mem);
  if (resendBlocked(S, w.address, x)) {
    x.resendOut = x.resending;
    API.saveMemory(S, st(S).mem).catch(() => {});
    return say(S, A, true, RESEND_REFUSED.done);
  }
  x.attempted = true;
  await API.saveMemory(S, st(S).mem);
  try { await postJson(API.SUBMIT, x.submit); x.sentByPage = true; heldSent(S, w.address, x.txId, { until: W.heldEnd(x) }); await API.saveMemory(S, st(S).mem); say(S, A, false, tr("Sent.")); }
  catch (e) {
    // tried: it may have gone, whatever the answer. A refusal of the same
    // signed bytes most often means the first copy went through already
    // (its number is used), so it never reads as failed. A busy node (5xx)
    // says so in its own words.
    const refused = !!(e && e.status && !e.lost);
    if (x.kind === "payment") { heldSent(S, w.address, x.txId, { why: refused ? "refused" : "lost", until: W.heldEnd(x) }); API.saveMemory(S, st(S).mem).catch(() => {}); }
    // a stop the node refused before isn't used up: its refusal again is
    // the refusal itself
    const turnedDown = refused && e.status < 500 && !(x.kind === "stop" && (x.refused || x.lastState === "refused"));
    say(S, A, true, turnedDown ? (x.kind === "stop" ? RESEND_REFUSED.stop : RESEND_REFUSED.payment) : API.refusalWords(e));
  }
}
export const RESEND_REFUSED = {
  done: "It was cancelled, or the 6529 network already has it, so it isn't sent again.",
  stop: "This copy of the stop wasn't taken, so the stop may have gone through already. Check your wallet's page for the recovery.",
  payment: "This copy wasn't taken, so the payment may have gone through already. This app is checking with the 6529 network.",
};
// Whether sending a held transaction again could pay what is settled: its
// cancel confirmed or begun (here or in the stored copy, which another tab
// may have written), or its payment's record in a block, refused in one,
// settled or cancelled.
function resendBlocked(S, address, x) {
  const done = (r) => !!r && (r.state === "cancelled" || r.state === "in" || r.state === "failed" || !!r.settled);
  const recOf = (m) => m && (m.activity || []).find((y) => y && y.txId && lc(y.txId) === lc(x.txId));
  if (x.cancelled || Number(x.cancelling) > 0 || done(recOf(API.walletOf(st(S).mem, address)))) return true;
  const stored = API.storedMemory();
  const sw = stored && API.walletOf(stored, address);
  if (!sw) return false;
  const f = (sw.held || []).find((y) => y && lc(y.txId) === lc(x.txId));
  return done(recOf(sw)) || !!(f && (f.cancelled || Number(f.cancelling) > 0)) || (sw.doneHeld || []).some((y) => lc(y) === lc(x.txId) && !(f && !f.cancelled));
}

// ---------------------------------------------------------------- the code check (every 90 days)
function checkPage(S, A, w) {
  const box = codeBox("wlcheck");
  return [...head(tr("Check your recovery code"), tr("Type it from the paper. It's checked on this computer; nothing is sent and there's no fee.")), msgLine(S), box,
    h("div.btns.mt12", btn(tr("Check"), { on: async () => {
      let raw;
      try { raw = PK.parseRecoveryCode(box.value); } catch (_) { return say(S, A, true, W.SIGNUP.typedWrong); }
      const c = PK.recoverySigner(raw);
      const r = readOf(S, w.address) || {};
      const ok = r.policy && r.policy.members.some((m) => lc(R.wordAddress(m.id)) === lc(c.keyAddress));
      c.forget();
      if (!ok) return say(S, A, true, tr("That code isn't one of this wallet's signers. If you lost the paper, replace your recovery code with this computer and your recovery contact."));
      const mem = API.walletOf(st(S).mem, w.address) || w;
      const next = API.upsertWallet(st(S).mem, { ...mem, codeCheckedMs: now() });
      st(S).mem = next; await API.saveMemory(S, next);
      say(S, A, false, tr("Your recovery code works. Put it back where you keep it."));
    } })), back()];
}

// ---------------------------------------------------------------- Daily limit for a wallet app's wallet (Part C 6)
// The wallet app (EIP-1193, as Send and Identity use it) signs the first rules of
// the wallet at its own address; the recovery code signs as a new signer.
function protectPage(S, A) {
  const F = st(S).flow.protect || (st(S).flow.protect = { step: 1 });
  // the identity page's Daily limit on one wallet links here with it
  // (idwallets.js): Connect then wants that wallet
  if (F.step === 1 && !F.expect && typeof location !== "undefined" && location.search) {
    const q = new URLSearchParams(location.search).get("wallet");
    if (q && /^0x[0-9a-fA-F]{40}$/.test(q)) F.expect = lc(q);
  }
  const eth = typeof window !== "undefined" ? window.ethereum : null;
  const L = W.LIMIT;
  const app = L.appOf(protectApp(S, A, F));
  const days = R.DEFAULT_RECOVERY_DAYS;
  const title = L.title(F.account || F.expect);
  // the app's window has no wallet app: the step opens in the browser, where
  // the page says what a daily limit does
  if (inApp(S)) return [...head(title), msgLine(S), handCard(S, A, "/wallet/protect", "protect"), back()];
  const kids = [...head(title, L.today(app)), msgLine(S)];
  if (!eth) return [...kids, h("p.small", W.NO_WALLET_APP), back()];
  if (F.step === 1) {
    kids.push(h("p.small.m0", L.withLimit),
      h("ul.wlbullets", [L.pays(app, R.DEFAULT_LIMIT), L.makes, L.notWords(app)].map((t) => h("li", t))),
      F.expect ? h("p.small", L.stays(F.expect, null)) : null,
      h("p.small", L.ethereum(app)), h("p.cap", L.waits), h("p.cap", L.takeover(app, days)),
      h("div.btns.mt20", btn(L.set, { on: async () => {
        try {
          const acc = await eth.request({ method: "eth_requestAccounts" });
          const a = lc(acc && acc[0]);
          if (F.expect && a !== lc(F.expect)) return say(S, A, true, L.otherWallet(app, F.expect));
          const no = await protectCheck(S, a);
          if (no) return say(S, A, no[0], no[1]);
          F.account = a; F.step = 2; F.raw = PK.newRecoveryRaw(); F.fee = undefined; st(S).msg = null; protectFee(S, A, F); A.rerender();
        } catch (_) { say(S, A, true, L.noConnect(app)); }
      } })));
  } else if (F.step === 2) {
    const code = PK.recoveryCode(F.raw);
    kids.push(h("ul.wlbullets", [L.codeBullets(app, days)[0], ...W.SIGNUP.codeBullets.slice(1), L.codeBullets(app, days)[1]].map((t) => h("li", t))),
      h("div.wlcode", { "data-nocopy": "" }, PK.recoveryShown(code).split(" ").map((g) => h("span.wlgroup", g))),
      h("div.btns.mt16", btn(W.SIGNUP.print, { cls: "btn-ghost", on: printSheet }), btn(W.SIGNUP.written, { on: () => { F.step = 3; A.rerender(); } })),
      recoverySheet(code, "", F.account, false));
  } else {
    const box = codeBox("wlpcode");
    // the identity's other wallets, each next in the same way
    if (F.others === undefined) {
      F.others = null;
      getJson(`${API.ID_API}/identities/by-wallet/${F.account}?at=head`).then((v) => { F.others = ((v.data && v.data.wallets) || []).map(lc).filter((a) => a !== F.account); A.rerender(); }, () => { F.others = []; });
    }
    if (F.others && F.others.length) {
      kids.push(h("div.card.mt12", h("p.small.m0", L.others),
        h("div.btns.mt8", btn(F.queue ? L.othersNext : L.othersSet, { cls: "btn-ghost btn-sm", disabled: !!F.queue, on: () => { F.queue = [...F.others]; A.rerender(); } }))));
    }
    // the fee, from a draft of the same rules made at Connect (nothing signed)
    kids.push(h("p.small", W.SIGNUP.typeBack), box,
      h("p.small.mt12", L.pays(app, R.DEFAULT_LIMIT)),
      h("p.small", F.fee ? L.stays(F.account, W.feeMost(F.fee)) : F.fee === null ? `${L.stays(F.account, null)} ${L.feeWait}` : L.stays(F.account, null)),
      h("p.small", L.ethereum(app)),
      h("p.cap", L.approving(app)),
      h("p.mono.small", W.grouped(F.account || "")),
      h("div.btns.mt12", btn(L.approve(app), { on: () => protect(S, A, F, box.value) })));
  }
  kids.push(back());
  return kids;
}
// The wallet app's own name for this step: the name this computer saved
// with the wallet, else the one the browser's wallet app announces for its
// window.ethereum (EIP-6963); null when neither says.
function protectApp(S, A, F) {
  const a = F.account || F.expect;
  const rec = a ? API.walletOf(st(S).mem, a) : null;
  const k = rec && (rec.signers || []).find((x) => x && x.keyType === 1 && x.label && x.label !== "MetaMask" && API.nameOk(x.label));
  if (k) return k.label;
  try {
    discover(() => A.rerender());
    const announced = foundWallets().find((app) => app && app.provider === window.ethereum && app.info && app.info.uuid !== "window.ethereum" && app.info.name);
    return announced ? announced.info.name : null;
  } catch (_) { return null; }
}
// The rules' fee, worked out once from a draft of them (nothing is signed):
// the most the change can cost, shown before Approve and held to after.
function protectFee(S, A, F) {
  if (F.fee !== undefined || !F.account || !F.raw) return;
  F.fee = null;
  let code = null;
  try { code = API.codeSigner(F.raw); } catch (_) { return; }
  const policy = R.twoSignerPolicy([F.account], code.keyAddress);
  code.code.forget();
  draftFor(S, API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: F.account, signer: { keyType: 1, keyAddress: F.account }, newSigners: [{ keyType: 5, keyAddress: code.keyAddress, keyDesc: code.keyDesc }], body: policy }))
    .then((d) => { F.fee = API.maxFeeOf(d).toString(); A.rerender(); }, () => { F.fee = undefined; });
}
// The chain has rules for this wallet at its head: its protect from this
// computer is done (in a block from a peer, or the first of two tries), and
// what the page said of it goes.
function protectDone(S, a, r) {
  const mem = API.walletOf(st(S).mem, a);
  const open = (x) => x && x.kind === "protect" && x.state && x.state !== "in";
  if (!r || !r.known || !r.policy || !mem || !(mem.activity || []).some(open)) return;
  const said = mem.activity.filter(open).map((x) => (confirmWords(x) || [])[1]);
  if (st(S).msg && said.includes(st(S).msg[1])) st(S).msg = null;
  st(S).mem = API.upsertWallet(st(S).mem, { ...mem, activity: mem.activity.map((x) => (open(x) ? { ...x, state: "in" } : x)) });
  API.saveMemory(S, st(S).mem).catch(() => {});
}
// Before a protect is offered or signed: nothing while this computer's last
// try can still go through (protectOut), and nothing once the chain has rules
// for the wallet at its head, as a POLICY_SET the chain refuses in its block
// still pays its fee. A read that fails offers nothing either. [bad, words],
// or null to go on.
const PROTECT_UNCHECKED = W.LIMIT.unchecked;
export const PROTECTED_ALREADY = W.LIMIT.already;
async function protectCheck(S, a) {
  const last = ((API.walletOf(st(S).mem, a) || {}).activity || []).find((x) => x && x.kind === "protect");
  if (protectOut(last)) return [false, protectOutWords(last)];
  let v = null;
  try { v = await getJson(`${API.WALLETS}/${lc(a)}?at=head`); } catch (e) { if (!(e && e.status === 404)) return [true, PROTECT_UNCHECKED]; }
  const r = { known: true, ...((v && v.data) || {}) };
  if (!r.policy) return null;
  st(S).reads[lc(a)] = { ...(st(S).reads[lc(a)] || {}), ...r, failed: false };
  protectDone(S, a, r);
  return [false, PROTECTED_ALREADY];
}
async function protect(S, A, F, typed) {
  let raw;
  try { raw = PK.parseRecoveryCode(typed); } catch (_) { return say(S, A, true, W.SIGNUP.typedWrong); }
  if (!raw.every((x, i) => x === F.raw[i])) return say(S, A, true, W.SIGNUP.typedWrong);
  const no = await protectCheck(S, F.account);
  // protected meanwhile: back to Connect, with nothing to approve
  if (no && no[1] === PROTECTED_ALREADY) { F.step = 1; F.raw = null; }
  if (no) return say(S, A, no[0], no[1]);
  const code = API.codeSigner(raw);
  const policy = R.twoSignerPolicy([F.account], code.keyAddress);
  const M = { keyType: 1, keyAddress: F.account };
  try {
    // held to the fee the page showed
    const d = await draftFor(S, API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: F.account, signer: M, newSigners: [code], body: policy }), { mostFee: F.fee ? BigInt(F.fee) : undefined });
    const sig = await window.ethereum.request({ method: "eth_signTypedData_v4", params: [F.account, JSON.stringify(d.typedData)] });
    const mine = code.code.sign(API.idOf(d));
    code.code.forget();
    const [res] = await API.submitAll([d], [[{ role: 0, keyType: 1, sig }, { role: API.ROLE.NEW_SIGNER, keyType: 5, sig: mine.sig, proof: mine.proof }]]);
    if (!res.ok && !res.lost) throw res.error;
    const mem = API.upsertWallet(st(S).mem, { ...withRules({}, { limit: R.DEFAULT_LIMIT, days: R.DEFAULT_RECOVERY_DAYS, solo: 0, kind: null }, now()), address: F.account, signers: [{ keyType: 1, keyAddress: F.account, ...(protectApp(S, A, F) ? { label: protectApp(S, A, F) } : {}) }, { keyType: 5, keyAddress: code.keyAddress, label: "Recovery code" }], codeCheckedMs: now(), activity: [sentRec({ kind: "protect", limit: R.DEFAULT_LIMIT.toString(), txId: d.txId, at: now(), nonce: String(d.typedData.message.header.nonce), until: Number(d.typedData.message.header.expiresAt) })] });
    st(S).mem = mem; await API.saveMemory(S, mem);
    const queue = (F.queue || []).slice();
    if (queue.length) {
      const next = queue.shift();
      st(S).flow.protect = { step: 1, queue, expect: next };
      say(S, A, false, W.LIMIT.next(W.LIMIT.appOf(protectApp(S, A, F)), next));
      return;
    }
    st(S).flow.protect = null;
    A.go("/wallet");
  } catch (e) {
    code.code.forget();
    const app = W.LIMIT.appOf(protectApp(S, A, F));
    say(S, A, true, e && e.code === 4001 ? W.LIMIT.cancelled(app) : API.refusalWords(e, app), API.refusalDetail(e));
  }
}

// Held transactions (Part C 3.2): each is given to the node's hold once it
// is within a day of its time (the route takes at most a day ahead); with no
// route, this page sends it at its time while it is open. The signed body
// stays here, so one the node forgot (a restart) can be sent again by hand.
export function sendHeld(S, A) {
  const w = current(S);
  if (!w) return;
  const mem = API.walletOf(st(S).mem, w.address) || w;
  const t = now();
  // another tab may have cancelled it, or sent it, since this tab read its
  // memory: the stored copy decides (storage that can't be read, or holds
  // no record of this wallet: this tab's own copy stands)
  // a cancel begun in any tab (`cancelling`) stops a send or a hand-over
  // too, whatever that cancel ends in
  const goneElsewhere = (x) => {
    const stored = API.storedMemory();
    const sw = stored && API.walletOf(stored, w.address);
    const f = sw && (sw.held || []).find((y) => y && lc(y.txId) === lc(x.txId));
    return !!sw && (!f || !!f.cancelled || !!f.sentByPage || Number(f.cancelling) > 0 || (sw.doneHeld || []).some((y) => lc(y) === lc(x.txId)));
  };
  for (const x of mem.held || []) {
    if (x.cancelled || x.sentByPage || x.asking || x.refused || x.elsewhere || x.posting || Number(x.cancelling) > 0) continue;
    if (!x.byNode && x.sendAt - t <= API.HOLD_MOST_MS && x.sendAt > t && !x.noRoute && !(Number(x.holdRetryAt) > t)) {
      // Handed to the node only if no tab has begun to cancel it, or
      // cancelled or sent it: the flag is written first, then the stored
      // copy read, as a cancel writes first and reads second. That narrows
      // the race without closing it (storage isn't promised to be read in
      // order across tabs); the node refusing to hold again what it
      // cancelled or sent is the second guard. A definite answer ends the
      // hand-over: held (200, or 409 for one it holds or settled), or no
      // hold here (404, or another refusal: this page sends it at its
      // time). No answer keeps it handing, tried again in 15 seconds; a
      // cancel then goes through the node, and at its time, if the node's
      // list doesn't show it, this page sends it itself (the same signed
      // bytes: never paid twice).
      x.handing = now();
      API.saveMemory(S, st(S).mem).catch(() => {});
      if (goneElsewhere(x)) { x.handOut = now(); x.elsewhere = true; API.saveMemory(S, st(S).mem).catch(() => {}); continue; }
      x.asking = true;
      API.holdPayment({ submit: x.submit, txId: x.txId, notBeforeMs: x.sendAt }).then((r) => {
        x.asking = false; x.handOut = now();
        // the node cancelled it before sending it (another page or browser):
        // never held again or sent from here, under the cancel's own rule
        if (r.cancelled) nodeCancelled(S, w.address, x);
        // the node sent it already: the node's, and GET /tx decides
        else if (r.sent) { x.byNode = true; if (x.kind === "payment") heldSent(S, w.address, x.txId, { until: W.heldEnd(x) }); }
        else if (r.byNode) x.byNode = true; else x.noRoute = true;
        API.saveMemory(S, st(S).mem).catch(() => {});
      }, (e) => {
        x.asking = false;
        if (e && e.status && !e.lost && e.status < 500) { x.handOut = now(); x.noRoute = true; } else x.holdRetryAt = now() + 15_000;
        API.saveMemory(S, st(S).mem).catch(() => {});
      });
    } else if (!x.byNode && API.handingActive(x) && x.sendAt <= t && (st(S).flow.heldList || []).some((e) => e && lc(e.txId) === lc(x.txId))) {
      // the hand-over with no answer reached the node: it holds it
      x.byNode = true; x.handOut = now();
      API.saveMemory(S, st(S).mem).catch(() => {});
    } else if ((!x.byNode || x.selfSend) && (x.noRoute || API.handingActive(x)) && x.sendAt <= t && t <= W.heldEnd(x) && !(Number(x.retryAt) > t) && !x.elsewhere) {
      if (goneElsewhere(x)) { x.elsewhere = true; continue; }
      // The attempt is saved before the send, so another tab never takes
      // it as cancelled. Sent here: its record is "sent" (heldSent), before
      // the save drops the held entry. Any other answer: it may have gone,
      // so it is "sent" too and GET /tx decides; no answer, a lost one or a
      // busy node (503) is sent again in 15 seconds while its window is
      // open. No answer here takes its request's mark off.
      // in flight (`posting`): not sent again meanwhile; once done
      // (`sentByPage`), the save drops the held entry
      x.attempted = true;
      API.saveMemory(S, st(S).mem).catch(() => {});
      x.posting = true;
      const until = W.heldEnd(x);
      postJson(API.SUBMIT, x.submit).then(() => { x.posting = false; x.sentByPage = true; heldSent(S, w.address, x.txId, { until }); return API.saveMemory(S, st(S).mem); }, (e) => {
        x.posting = false;
        const lost = !(e && e.status) || !!(e && e.lost);
        if ((lost || (e && e.status === 503)) && now() <= until) x.retryAt = now() + 15_000; else x.sentByPage = true;
        heldSent(S, w.address, x.txId, { why: lost ? "lost" : "refused", until });
        API.saveMemory(S, st(S).mem).catch(() => {});
      });
    }
  }
}

// ---------------------------------------------------------------- Transactions
// "Your 6529 wallet" on Transactions (txfamilies.js txEntries): only while
// this computer holds a 6529 wallet whose sign-up is done and which it
// signs for with its passkey, not a MetaMask wallet it protects. Its words
// name the device as the wallet's own pages do (wallet-words.js devOf);
// the page lists each while GET ops lists the operation it sends.
export function txEntries(S) {
  // the wallet pages' memory where they made it, else this browser's own
  // and the node's copy, read without making the pages' state (S.wl)
  const m = (API.wlIsPicked(S) && S.wl.mem) || API.loadMemory(S);
  const w = (m.wallets || [])[0] || null;
  if (!w) return null;
  if (m.pending && lc(m.pending.address) === lc(w.address)) return null;
  const d = W.devOf(API.walletOf(m, w.address) || w);
  if (d.metamask) return null;
  const e = (route, glyph, name, line, op) => ({ route, glyph, name, line, op });
  return { key: "wallet", label: tr("Your 6529 wallet"), entries: [
    e("/wallet/pay", "out", tr("Pay"), tr`From your 6529 wallet to another address. ${d.Dev} signs up to your daily limit; more needs your recovery code too.`, "BALANCE_TRANSFER"),
    e("/wallet/lock", "lock", tr("Lock"), tr`Stops ${d.dev} paying or changing anything alone for a while, if it's lost. ${d.Dev} or your recovery code can lock.`, "WALLET_LOCK"),
    e("/wallet/limit", "coins", tr("Daily limit"), tr`What ${d.dev} pays alone each day. ${d.Dev} and your recovery code sign.`, "POLICY_SET"),
    e("/wallet/contact", "person", tr("Recovery contacts"), tr`Someone who helps you get your wallet back. ${d.Dev} and your recovery code sign.`, "POLICY_SET"),
    e("/wallet/devices", "computer", tr("Devices"), tr`The computers and phones that sign for your wallet. ${d.Dev} and your recovery code sign.`, "POLICY_SET"),
  ] };
}
