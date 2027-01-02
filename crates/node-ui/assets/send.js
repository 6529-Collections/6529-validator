import { tr } from "./language.js";
// Send (rc.16): $fake6529 from this wallet's address to another, signed by
// the holder's own wallet in the browser, as Authorize is. The node drafts
// the transfer; this page checks the draft whole before any wallet sees it
// (wallet-api.js checkedDraft, the one whole draft check); the wallet signs
// the page's own checked copy; the node sends it and follows it to final.
// The validator key never signs a transfer.

import { h, icon, btn, howBox, nothingToDo, dayDate, here, localDate, nb, getJson, postJson, appTalks, lostAnswer } from "./lib.js";
import { discover, foundWallets, sessionLink, deviceLinks } from "./grant.js";
import { BALANCE_TAB } from "./nav.js";
import { chainSigning, selfJoin, joinsWhen, waitLine, startsAt, seatedAccount, chainSeat, authUnknown, seatLine, switchWords } from "./chainauth.js";
import { testHandleFormat, levelHandles, paymentAddress, lookupHandle, displayHandle, units, amount, feeAmount, parseAmount, rawParts, isAddress, checksumOk, linearFallback, rulesV7, addressWord, MAX_TRANSFER_WORK } from "./chain.js";
import { coverFor, coverFields, coverLocalFields, coverFee, coverRefused, coverLine, coverMost, coverPayerProblem, coverSetAside, sponsorRule, SPONSOR_BOUND, OTHER_PAYER } from "./sponsorfee.js";
import { normalizeSig, refusalWords, rememberChange } from "./identity.js";
import { noteSent, spaceOfHeader, staleWhy, sentIn, nextNonce, reserveNumbers, reserveAt, freeNumbers, gapWords, unsentWait, waitNote } from "./pending.js";
import { waitChoices } from "./rules.js";
import { intoWords } from "./records.js";
import { draftCtx, checkedDraft, fromTransferDraft, approveDrafts, browserSigner, MISMATCH_WORDS, TRANSFER_BYTES_MOST } from "./wallet-api.js";
import { DONE, WAITING, NOT_KEPT_CHECK, finalNote, rowAfterBlock, afterWords, seenBlock, waitNote as blockWaitNote, memo } from "./txstate.js";
import { askHold, holdOf, holdNote, addressKey, needsAddressCheck, checkingAddress, addressCheck, refusalCode, SIGNED_BEFORE_HOLD, keepPlace, placeFor, samePlace, placeFields, placeGone, SIGN_AGAIN, LOST_PLACE } from "./held.js";

const DAY_MS = 86400000;
const sec = (ms) => Math.floor(ms / 1000);
const short = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a);
const mono = (a) => h("span.mono", short(a));
const flow = (S) => S.send || (S.send = { wallet: null, account: null, phase: "idle", to: "", amt: "", addr: {}, msg: null, req: 0, mostSeen: null, coverSeen: null, cover: null, checked: null, from: null, look: {}, connectAt: 0, locked: false });
// How long a wallet may take to answer the connect before the page says it
// hasn't answered, in place of a Sign button that can't be pressed.
export const WALLET_WAIT_MS = 4000;
// How often the wallet's own unlock check is asked again while it connects,
// and for how long: past that the page stops asking, and says only that the
// wallet hasn't answered.
export const UNLOCK_CHECK_MS = 1000;
export const UNLOCK_CHECK_FOR_MS = 120000;
// The connect tries each wallet still holds open, across Try again and
// "Use another wallet": a wallet's answer to any of them counts.
const openTries = new WeakMap();
const tries = (w) => openTries.get(w) || 0;
// A wallet's answer that it is still working on an earlier try: MetaMask's
// -32002, Rabby's -32001 ("Already processing unlock" or "connect").
const stillWorking = (e) => !!e && (e.code === -32002 || (e.code === -32001 && /already processing|already pending|please wait/i.test(String(e.message || ""))));
// Fees that just work (sponsorfee.js): a sponsorship that covers this
// wallet's transfers pays their fee in fee mode 1, from rule version 11.
// Worked out while the form is idle, kept while the wallet is open.
const TRANSFER = "0x0901";
const coverOf = (S, A) => (sponsorRule(S.chain) ? coverFor(S, A, { wallet: sourceOf(S, A), spec: { op: "BALANCE_TRANSFER", principal: null }, code: TRANSFER, now: nodeNow(S) }) : null);
// A sponsorship shown as paying is one the node has passed (M4):
// while its fee-mode-1 probe draft is out, the page says it is checking it.
const usedCover = (G) => (G.cover && G.cover.use && !G.cover.checking ? G.cover : null);
// The probe: a fee-mode-1 draft of 1 base unit to an address that isn't
// this wallet, through the route the transfer itself drafts by (the local
// one for this validator's wallet, the identity routes for another), so
// the node runs the sponsorship's checks for this wallet before the page
// says it pays. "ok", "refused" (set aside with the node's words), "?" (the
// node didn't say), "other" (it named another payer), or undefined while
// it is out. A passed probe stands 10 minutes: the local route keeps each
// draft in its books, so the page asks rarely, and the transfer's own draft
// at Sign runs the same checks again. A probe the node didn't answer is
// asked again after a minute.
const PROBE_TO = "0x0000000000000000000000000000000000000001";
function coverProbe(S, A, cover, from) {
  const G = flow(S), L = G.look || (G.look = {}), key = `cp:${cover.key}:${cover.allowanceId}`;
  const v = L[key];
  if (v && (v.busy || Date.now() - v.at < (v.value === "?" ? 60000 : 600000))) return v.value;
  L[key] = { busy: true, value: v ? v.value : undefined };
  const local = from === lc(S.awards && S.awards.account);
  const ask = local ? postJson("/api/v1/transfers/draft", { to: PROBE_TO, amount: "1", ...coverLocalFields(cover) })
    : postJson(`${ID_API}/draft`, { ...altRequest(S, from, PROBE_TO, 1n), ...coverFields(cover) }).then((r) => r && r.data);
  ask.then((d) => {
    L[key] = { at: Date.now(), value: coverPayerProblem(cover, d) ? "other" : "ok" };
    A.rerender();
  }, (e) => {
    L[key] = { at: Date.now(), value: coverRefused(S, cover, e) ? "refused" : "?" };
    A.rerender();
  });
  return L[key].value;
}
// A sponsorship whose draft named another payer: set aside for this page,
// its probe forgotten, so the next draft is the wallet's own.
function dropCover(S, cover) {
  if (!cover) return;
  coverSetAside(S, cover, OTHER_PAYER);
  const L = flow(S).look;
  if (L) delete L[`cp:${cover.key}:${cover.allowanceId}`];
}
// The sponsorship for the form, as the probe has it.
function coverChecked(S, A) {
  let c = coverOf(S, A);
  if (!c || !c.use) return c;
  const pv = coverProbe(S, A, c, sourceOf(S));
  if (pv === "refused") { c = coverOf(S, A); if (c && c.use) c = { ...c, use: false, why: tr("This validator refused it.") }; }
  else if (pv === "other") c = { ...c, use: false, why: OTHER_PAYER };
  else if (pv === "?") c = { ...c, use: false, why: tr("This validator couldn't check it just now.") };
  else if (pv !== "ok") c = { ...c, checking: true };
  return c;
}
// /chain's figures for a fee-mode-1 transfer (fees.transfer_sponsored, from
// the rule version that takes it): its maxWork and the most its fee can
// be, the same a fee-mode-1 draft carries; null from a node that doesn't
// give them, where the page works them out (SPONSOR_BOUND, coverMost).
const sponsoredFigures = (c) => { const t = c && c.fees && c.fees.transfer_sponsored; return t && typeof t === "object" && /^[1-9]\d*$/.test(String(t.max_work)) && /^\d+$/.test(String(t.most)) ? { work: BigInt(t.max_work), most: units(String(t.most)) } : null; };
const coverWords = (cover, why) => `${cover.name}'s sponsorship can't pay for this: ${why} Nothing was sent. Sign again to pay the fee yourself.`;
// The work a transfer's draft may claim: /chain's figure, and in fee mode 1
// the sponsorship's checks on top (sponsorfee.js SPONSOR_BOUND).
const workOf = (c) => (c.fees && /^[1-9]\d*$/.test(String(c.fees.transfer_max_work)) ? BigInt(c.fees.transfer_max_work) : MAX_TRANSFER_WORK);
// The ID the identity routes' fee probe is kept under: a sponsored one apart.
const probeKey = (from, to, cover) => `pr:${from}:${lc(to)}${cover ? `:${cover.allowanceId}` : ""}`;
const lc = (x) => String(x == null ? "" : x).toLowerCase();
const ZERO32 = "0x" + "0".repeat(64);
// A fee, as every screen writes it: two decimals.
const fee = feeAmount;
// An exact amount as the holder typed it: every decimal it has, none more.
const exact = (u) => amount(u.toString(), { dp: 18 }).replace(/\.?0+$/, "");
// An amount in a sentence: two decimals, or every decimal one below a cent's step has.
const whatAmount = (u) => (BigInt(u) % 10n ** 16n === 0n ? amount(BigInt(u).toString()) : exact(BigInt(u)));

export function resetSend(S) { S.send = null; }

// ---------------------------------------------------------------- the page
export function sendPage(S, A, id) {
  // the 6529 wallet's first-fee step links here with the wallet's address (wallet.js)
  if (!id && typeof location !== "undefined" && location.search && !(S.send && S.send.to)) {
    const q = new URLSearchParams(location.search).get("to");
    if (q && /^0x[0-9a-fA-F]{40}$/.test(q)) flow(S).to = q;
  }
  // the identity page's Send on one wallet links here with that wallet
  // (idwallets.js); it sends from it when it is one of the identity's (sourceOf)
  if (!id && typeof location !== "undefined" && location.search && !(S.send && S.send.from)) {
    const f = new URLSearchParams(location.search).get("from");
    if (f && /^0x[0-9a-fA-F]{40}$/.test(f)) flow(S).from = f.toLowerCase();
  }
  // the form under Transactions, where Send lives (29 Nov); a sent
  // transfer's page under Account, whose list it is opened from, as its
  // Back and its button say (lib.js backParent)
  const under = id ? "account" : "transactions";
  const top = { on: under, crumb: tr("Send") };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: under, title: tr("Send") });
  const c = S.chain, a = S.awards;
  if (c === undefined) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (c === null) return wrap(answer(null, tr("Send isn't here yet."), tr("This release of the validator doesn't run the 6529 chain.")));
  const cur = c.currency.symbol;
  // The chain's own state first: off, stopped or catching up says so
  // whatever the awards read gave (the node answers 503 while it has no
  // read, which leaves the awards unread, never "no chain").
  if (c.state === "off" || c.state === "stopped" || c.state === "catching_up") return wrap(answer(cur, tr`Send ${cur}.`, c.state === "catching_up" ? tr("This computer is catching up with the chain. Send opens once it has the latest blocks.") : tr("The chain isn't running here, so nothing can be sent from this computer now.")));
  if (c.state === "before_start") return wrap(answer(cur, tr`Send ${cur}.`, startsAt(c) ? tr`Sending opens when the 6529 chain starts, on ${startsAt(c)}.` : tr("Sending opens when the 6529 chain starts.")));
  if (id) return wrap(status(S, A, cur, id));
  // live, no peers or stalled, with the awards not read yet
  if (a === undefined) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (!SEND_OPEN) return wrap([answer(cur, tr("Sending isn't open yet."), tr`Sending ${cur} opens with the next update. Your awards still vest and reach you each day.`), h("div.hbody.mt16", nothingToDo()), h("div.btns.mt20", btn(tr(BALANCE_TAB), { href: "/account", cls: "btn-ghost", icon: "coins" }))]);
  // no account of this computer's on the chain (404), or one it only
  // watches and the chain doesn't seat (an account the chain seats, its seat
  // on another computer's key, sends as Account shows it: chainSeat)
  if (!a || (a.role === "watcher" && !seatedAccount(S, a))) {
    if (chainSigning()) return wrap(answer(cur, tr`Send ${cur}.`, tr`Your wallet sends ${cur} once this validator is authorized for the chain.`, btn(tr("Authorize for the chain"), { href: "/keys/chain" })));
    // as Account says it (chainauth.js chainSeat): the chain's record of
    // the account's seat, reading while it is unknown, else rc.16's words
    const seat = chainSeat(S);
    if (!seat && authUnknown(S)) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
    const lede = !seat ? tr`Your validator joins the 6529 chain ${joinsWhen(S)}, and earns ${cur} from then on.`
      : seat.mine ? tr`Your validator is on the chain. Its awards show on ${tr(BALANCE_TAB)} once this computer has read them.` : seatLine(S);
    const calm = seat ? seat.mine || !!selfJoin(S) || !!switchWords(S) : !!selfJoin(S);
    return wrap([answer(cur, tr("Nothing to send yet."), lede), h("div.hbody.mt16", calm ? nothingToDo() : waitLine(S)), h("div.btns.mt20", btn(tr(BALANCE_TAB), { href: "/account", cls: "btn-ghost", icon: "coins" }))]);
  }
  if (c.state !== "live" && c.state !== "no_peers") return wrap(answer(cur, tr`Send ${cur}.`, c.state === "catching_up" ? tr("This computer is catching up with the chain. Send opens once it has the latest blocks.") : tr("The chain isn't running here, so nothing can be sent from this computer now.")));
  // Nothing to send yet: say the awards are vesting, and when the first
  // part becomes available, in the holder's own time (11
  // Nov: on the chain's first day nobody has any until the first release).
  if (units(a.spendable) === 0n && !(rulesV7(c) && othersHold(S, A))) return wrap(nothingYet(S, cur));
  if (S.session && S.session.admin === false) return wrap(answer(cur, tr`Send ${cur}.`, tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to send.")));
  if (appTalks(S)) return wrap(appWindow(S, A, cur));
  const G = flow(S);
  discover(() => A.rerender());
  const wallets = foundWallets();
  if (!G.wallet) return wrap(choose(S, A, cur, wallets));
  if (G.account && a.account && lc(G.account) !== sourceOf(S, A)) return wrap(wrongWallet(S, A, cur));
  return wrap(form(S, A, cur));
}

// ---------------------------------------------------------------- rule version 7: your wallets, and handles
// From rule version 7 each wallet holds its own $fake6529 (29 Nov:
// addresses hold it, and an identity holds what its wallets hold), so Send
// sends from any wallet of this validator's identity, and to a handle as
// the address the chain names for it. Small reads, kept a little while in
// G.look: { [key]: { at, value } }, value undefined while asked, false for
// none (404), "?" when the node didn't say.
function look(S, A, key, url, pick, ttl = 30000) {
  const G = flow(S), L = G.look || (G.look = {});
  const v = L[key];
  if (v && (v.busy || Date.now() - v.at < ttl)) return v.value;
  L[key] = { busy: true, value: v ? v.value : undefined };
  getJson(url).then((r) => { L[key] = { at: Date.now(), value: pick(r) }; A.rerender(); }, (e) => { L[key] = { at: Date.now(), value: e && e.status === 404 ? false : "?" }; A.rerender(); });
  return L[key].value;
}
const seen = (S, key) => { const v = (flow(S).look || {})[key]; return v ? v.value : undefined; };
const ID_API = "/api/v1/chain/id";
// This validator's identity (its wallets), its wallets' balances, and a
// handle's identity: asked here, read by sendModel.
const askIdentity = (S, A) => look(S, A, `id:${lc(S.awards.account)}`, `${ID_API}/identities/by-wallet/${lc(S.awards.account)}?at=head`, (r) => (r && r.data) || "?");
const askBalance = (S, A, w) => look(S, A, `bal:${lc(w)}`, `/api/v1/chain/account/${lc(w)}`, (r) => (r && /^\d{1,40}$/.test(String(r.available)) ? String(r.available) : "?"), 15000);
// A 64-digit account typed as the recipient: what the identity route says
// it is (a person's identity or a shared wallet), so the refusal says the
// right thing (records.js intoWords).
const askKind = (S, A, p) => look(S, A, `k:${lc(p)}`, `${ID_API}/identities/${lc(p)}?at=head`, (r) => (r && r.data && typeof r.data.kind === "string" ? r.data.kind : "?"));
const kindName = (k) => (k === "person" ? { kind: "identity" } : k === "shared" ? { kind: "shared" } : null);
const askHandle = (S, A, hd) => look(S, A, `h:${hd}`, `${ID_API}/identities/by-handle/${hd}?at=head`, (r) => (r && r.data) || "?");
// The wallets Send can send from: this validator's, then its identity's others.
export function sourceWallets(S) {
  const me = lc(S.awards && S.awards.account);
  const id = rulesV7(S.chain) ? seen(S, `id:${me}`) : undefined;
  const ws = id && typeof id === "object" && Array.isArray(id.wallets) ? id.wallets.map(lc) : [];
  return [me, ...ws.filter((w) => w !== me)];
}
// The wallet Send sends from: the one picked, else the connected wallet
// when it is one of them, else this validator's.
function sourceOf(S, A) {
  const G = flow(S), me = lc(S.awards.account);
  if (!rulesV7(S.chain)) return me;
  if (A) askIdentity(S, A);
  const ws = sourceWallets(S);
  if (G.from && ws.includes(lc(G.from))) return lc(G.from);
  if (G.account && ws.includes(lc(G.account))) return lc(G.account);
  return me;
}
// Whether another wallet of the identity holds anything to send (asked).
function othersHold(S, A) {
  askIdentity(S, A);
  return sourceWallets(S).slice(1).some((w) => { const b = askBalance(S, A, w); return typeof b === "string" && /^\d+$/.test(b) && BigInt(b) > 0n; });
}
// Where a handle sends to, by the chain's rule for an identity's one
// address (P61 1.14, "the primary address"): the delegate of its newest
// unexpired Primary Address (997) delegation still bound to it, else its
// anchor. The node gives it as the identity's `primary`, and says which
// (`primarySource`). The words say which wallet, and why when it has more.
export function handleWords(hd, id) {
  const to = lc(id.primary), n = (id.wallets || []).length;
  const base = ["Goes to ", mono(to), `, @${displayHandle(hd)}'s ${n > 1 ? "primary " : ""}wallet.`];
  if (n < 2) return base;
  return [...base, id.primarySource === "delegation"
    ? tr` It has ${n} wallets, and its Primary Address delegation names this one.`
    : tr` It has ${n} wallets. With no Primary Address delegation set, the chain counts this one as its primary.`];
}
// A wallet other than this validator's drafts through the identity routes
// (the local transfer draft is this validator's account's alone): its most
// fee and work, asked once per source and recipient, so the page shows the
// limit the wallet will sign.
// With a sponsorship (fee mode 1) the probe is drafted in that mode, so its
// figures are the sponsored ones; one the sponsorship can't pay sets it
// aside (sponsorfee.js coverRefused), and the page asks again without it.
function askProbe(S, A, from, to, cover) {
  const G = flow(S), L = G.look || (G.look = {}), key = probeKey(from, to, cover);
  const v = L[key];
  if (v) return v.value;
  L[key] = { busy: true, value: undefined };
  postJson(`${ID_API}/draft`, { ...altRequest(S, from, to, 1n), ...coverFields(cover) }).then((r) => {
    const f = r && r.data && r.data.fee;
    L[key] = { at: Date.now(), value: f && /^\d+$/.test(String(f.maxFee)) && /^\d+$/.test(String(f.maxWork)) ? { maxFee: String(f.maxFee), maxWork: String(f.maxWork) } : "?" };
    A.rerender();
  }, (e) => { coverRefused(S, cover, e); L[key] = { at: Date.now(), value: "?" }; A.rerender(); });
  return undefined;
}
const altRequest = (S, from, to, amt) => ({ opType: "BALANCE_TRANSFER", principal: null, signer: from, body: { assetId: lc(S.chain.currency.asset_id), amount: amt.toString(), recipientKind: 2, recipient: addressWord(to), memo: ZERO32 } });

// Send may ship off in rc.16 (11 Nov: it ships only when
// the engine's routes pass their review at the cut). Off, nothing offers to
// send, and every way in says it opens with the next update. The shots set
// window.__sendOff before the page loads.
let SEND_OPEN = !(typeof window !== "undefined" && window.__sendOff === true);
export const setSendOpen = (on) => { SEND_OPEN = !!on; };
export const sendOpen = () => SEND_OPEN;

const head = (cur, title, lede) => [h("h1.h1", title), h("p.lede", lede)];
// Head and body in the left column, the side beside both; on a phone the
// side comes between them, so the wallet shows before the form (app.css).
export const layout = (cls, headKids, bodyKids, sideKids) => h(`div.sendgrid${cls}`, h("div.sghead", { "data-answer": "" }, headKids), h("div.side", sideKids), h("div.sgbody", bodyKids));
const LEDE = "Your wallet signs it. A transfer can't be undone, and it's final in about 10 minutes.";

// The first release, from the node: its next payout, or the day the
// chain authorization says the first part becomes available. Under vestRule
// 2 a node before rc.18 gives rule version 1's amount, so its day alone.
function nothingYet(S, cur) {
  const a = S.awards, np = a.next_payout, au = S.chainAuth;
  const vesting = units(a.vesting) > 0n;
  const noAmount = linearFallback(S.chain, a);
  // "Sun 22 Nov after 19:04 your time (Mon 00:04 UTC)": the release comes
  // with the 00:04 step and can land a little later, as Awards says it;
  // the time and its UTC each kept on one line
  const when = (unix) => `${localDate(unix)} after ${here(unix).replace(/\d\d:\d\d your time|\([^)]*\)|\d\d:\d\d UTC/g, (m) => nb(m))}`;
  let lede, known = true;
  // When it becomes available: a time, so "available"; what the wallet
  // holds is its "Balance" (15 Nov), never "to spend" (14
  // Nov: no push to spend).
  if (np && np.expected) lede = tr`Your awards are vesting. Your first ${cur}${noAmount ? "" : `, about ${amount(np.amount, { dp: 0 })},`} is expected to be available around ${dayDate(np.day)}.`;
  else if (np && units(np.amount) > 0n) lede = noAmount ? tr`Your awards are vesting. Your first ${cur} becomes available ${when(Math.floor(np.time / 1000))}.` : tr`Your awards are vesting. The first ${amount(np.amount)} becomes available ${when(Math.floor(np.time / 1000))}.`;
  else if (au && au.first_spendable_day != null) {
    const t = when(au.first_spendable_day * 86400 + 240);
    lede = vesting ? tr`Your awards are vesting. Your first ${cur} becomes available ${t}.` : tr`Awards vest before you can send them. The first becomes available ${t}.`;
  } else if (vesting) lede = tr("Your awards are vesting. Some of what's vesting is released to you each morning at 00:04 UTC.");
  else { lede = tr("Your validator hasn't earned an award yet. Each one starts vesting the morning after it's earned."); known = false; }
  return [answer(cur, tr("Nothing to send yet."), lede), h("div.hbody.mt16", nothingToDo(known ? tr("It arrives by itself.") : "")), h("div.btns.mt20", btn(tr(BALANCE_TAB), { href: "/account", cls: "btn-ghost", icon: "coins" }))];
}

function answer(cur, title, lede, action) {
  // the headline's gap above the lede, as on the failed and final screens
  return h("div", { "data-answer": "" }, h("div.eyebrow1.mb12", h("span.label", tr("Send"))), h("h1.h1.mb12", title), h("p.lede", lede), action ? h("div.btns.mt20", action) : null);
}

// In the app's window there is no wallet: the step opens in the browser,
// signed in, as Authorize does.
function appWindow(S, A, cur) {
  const url = sessionLink(S, A, "/transactions/send");
  return layout("", head(cur, tr`Send ${cur}.`, tr("Your wallet signs the transfer. Nothing is sent until you sign.")),
    [h("div.btns", h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer", "aria-disabled": url ? null : "true", onclick: (e) => { if (!url) { e.preventDefault(); A.flash(tr("The link is on its way. Press again in a moment.")); } } }, icon("globe", ""), h("span", tr("Send from your browser")))),
      h("p.cap.mt12", tr("This opens Send in your default browser, signed in."))],
    otherWays(S, A));
}

function otherWays(S, A) {
  return h("div.card", h("span.label", tr("Other ways to sign")), h("ul.list.tight",
    h("li", icon("globe", "g"), h("span", h("b", tr("Another browser. ")), tr("Open Send there with a one-time link."), deviceLinks(S, A, "/transactions/send"))),
    h("li", icon("key", "g"), h("span", h("b", tr("A hardware wallet. ")), "Connect it through MetaMask or Rabby in your browser."))));
}

function choose(S, A, cur, wallets) {
  const G = flow(S);
  return layout("", head(cur, tr`Send ${cur}.`, LEDE), [
    wallets.length ? h("div.card", h("span.label", tr("Wallets in this browser")), h("div.wallets", wallets.map((w) => h("button.wallet", { type: "button", onclick: () => connect(S, A, w) },
      w.info.icon && /^data:image\/(png|svg\+xml|webp|jpeg|gif);/i.test(w.info.icon) ? h("img", { src: w.info.icon, alt: "" }) : h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()),
      h("span", w.info.name || tr("Browser wallet"), h("small", G.phase === "connecting" && G.wallet === w ? tr("Connecting…") : "found"))))))
      : h("div.card.dashed", h("p.statehead", icon("info", "g"), tr("No wallet in this browser.")), h("p.small.m0", tr("Use the browser where your wallet is, or one of the other ways."))),
    G.msg ? h("p.fielderr", icon("alert", "g"), G.msg) : null],
  otherWays(S, A));
}

async function connect(S, A, w) {
  if (!w || !w.provider) return;
  const G = flow(S);
  const same = G.wallet === w && G.phase === "connecting";
  if (!same) G.locked = false;
  // Try again while the wallet still holds a try keeps the card up; a new
  // connect, or one with no try open, waits again
  if (!same || tries(w) === 0) G.connectAt = Date.now();
  G.req++;
  Object.assign(G, { wallet: w, phase: "connecting", msg: null });
  openTries.set(w, tries(w) + 1);
  // this page still connecting this wallet: any try's answer counts
  const on = () => S.send === G && G.wallet === w && G.phase === "connecting";
  // Send still shown (the app's path; none in a page drawn on its own)
  const shown = () => S.path == null || /^\/(transactions|awards)\/send(\/|$)/.test(S.path);
  A.rerender();
  // past the wait with no answer, the page says so (walletWait)
  const t = setTimeout(() => { if (on()) A.rerender(); }, WALLET_WAIT_MS + 50);
  if (t && typeof t.unref === "function") t.unref();
  unlockCheck(G, A, w, on, shown);
  let accounts = null, err = null;
  try {
    // the connect itself: it is what asks the wallet to unlock or to let this page in
    accounts = await w.provider.request({ method: "eth_requestAccounts" });
  } catch (e) {
    err = e || {};
  }
  openTries.set(w, Math.max(0, tries(w) - 1));
  if (!on()) return;
  if (!err) {
    // an earlier try that answers after Try again connects all the same
    const acct = accounts && accounts[0] ? String(accounts[0]) : "";
    if (isAddress(acct)) { Object.assign(G, { account: acct, phase: "idle", locked: false }); return A.rerender(); }
    err = { code: -1 };
  }
  // the wallet says it is still working on an earlier try, or another try
  // is still open: keep waiting for that one. A cancel in the wallet, on
  // any try, ends the connect.
  if (err.code !== 4001 && (stillWorking(err) || tries(w) > 0)) return A.rerender();
  Object.assign(G, { wallet: null, phase: "idle", locked: false, msg: err.code === 4001 ? tr`You cancelled in ${w.info.name || "your wallet"}. Nothing was connected.` : tr`${w.info.name || "Your wallet"} didn't answer. Try again.` });
  A.rerender();
}
// The wallet's own unlock check, where its provider has one (MetaMask's
// _metamask.isUnlocked): only then does the page say it is locked. Asked
// again each second while the page connects the wallet, so "locked" goes
// once it is unlocked; one check at a time, the latest connect's. It stops
// when the page has moved on or Send is left, and after UNLOCK_CHECK_FOR_MS;
// "locked" goes too then, since it can't be told any more. An empty account
// list doesn't tell: a page never connected gets one too.
function unlockCheck(G, A, w, on, shown) {
  const mm = w.provider && w.provider._metamask;
  if (!mm || typeof mm.isUnlocked !== "function") return;
  const mine = {};
  G.unlockBy = mine;
  const until = Date.now() + UNLOCK_CHECK_FOR_MS;
  const going = () => on() && G.unlockBy === mine;
  const ask = () => {
    if (!going()) return;
    if (Date.now() >= until || !shown()) {
      G.unlockBy = null;
      if (G.locked) { G.locked = false; A.rerender(); }
      return;
    }
    Promise.resolve().then(() => mm.isUnlocked()).then((u) => {
      if (!going()) return;
      if ((u === false) !== G.locked) { G.locked = u === false; A.rerender(); }
      const t = setTimeout(ask, UNLOCK_CHECK_MS);
      if (t && typeof t.unref === "function") t.unref();
    }, () => {});
  };
  ask();
}
// A connect the person leaves: the wallet list comes back, and a try the
// wallet still holds no longer counts here.
function endConnect(G) {
  G.req++;
  Object.assign(G, { wallet: null, phase: "idle", locked: false, msg: null });
}
// A plain click on a link, which this page follows: the main button, no
// key held. Any other click opens the link elsewhere and leaves this page
// as it is.
const plainClick = (e) => !e || ((e.button == null || e.button === 0) && !e.ctrlKey && !e.metaKey && !e.shiftKey && !e.altKey);
// A wallet that hasn't answered the connect: locked, where the wallet says
// so, or no answer past the wait. In place of the button that can't be
// pressed, what to do, and Try again.
function walletWait(S, A, name) {
  const G = flow(S);
  if (G.phase !== "connecting" || !G.wallet) return null;
  if (!G.locked && Date.now() - (G.connectAt || 0) < WALLET_WAIT_MS) return null;
  const Name = name.charAt(0).toUpperCase() + name.slice(1);
  const w = G.wallet;
  return h("div.card.tight.walletwait", { role: "status", "data-wallet-wait": G.locked ? "locked" : "silent" },
    h("p.statehead", icon(G.locked ? "lock" : "clock", "g"), h("span", G.locked ? tr`${Name} is locked` : tr`${Name} hasn't answered`)),
    h("p.small.m0", G.locked ? tr`Open ${name} from your browser's toolbar and unlock it. Then press Try again.` : tr`It may be locked, or waiting for you to approve this page. Open ${name} from your browser's toolbar, then press Try again.`),
    // Try again asks the wallet this card was drawn for
    h("div.btns.mt16", btn(tr("Try again"), { on: () => connect(S, A, w) }),
      btn(tr("Use another wallet"), { cls: "btn-quiet", on: () => { endConnect(G); A.rerender(); } }),
      // Cancel ends the connect as it leaves
      btn(tr("Cancel"), { href: "/transactions", cls: "btn-quiet", on: (e) => { if (plainClick(e)) endConnect(G); } })));
}
// Why Sign can't be pressed, said right under it: the first thing still
// missing or still being checked. Null when it can be pressed.
export function signWhy(S, m, name) {
  const G = flow(S);
  if (m.ready) return null;
  if (G.phase === "connecting") return tr`Connecting to ${name}…`;
  if (!m.typed) return rulesV7(S.chain) ? tr("Type the address or handle to send to.") : tr("Type the address to send to.");
  if (!m.toOk) return tr("See the note under To.");
  if (!String(G.amt || "").trim()) return tr("Type the amount to send.");
  if (m.amtNote) return tr("See the note under Amount.");
  if (G.cover && G.cover.use && G.cover.checking && String(G.cover.key || "").startsWith(`${m.from}:`)) return tr("Checking the sponsorship that pays the fee…");
  if (m.amtWait || m.amt == null) return tr("Checking this wallet's balance and fee…");
  if (m.hold && m.hold.block) return tr("See the note above the fee.");
  return null;
}

function walletCard(S, cur, ok, spend) {
  const G = flow(S), a = S.awards;
  const held = spend != null ? spend.toString() : a.spendable;
  return h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", (G.wallet.info.name || "?").slice(0, 1)), G.wallet.info.name || tr("Your wallet")), h("div.waddr", short(G.account)),
    h("div", { class: `wline${ok ? "" : " bad"}` }, icon(ok ? "checkc" : "alert", "g"), h("span", ok ? tr`Holds your ${amount(held)} ${cur}.` : tr`Holds no ${cur}. Only the wallet that holds it can send it.`)));
}

function wrongWallet(S, A, cur) {
  const G = flow(S), a = S.awards, name = G.wallet.info.name || "your wallet";
  const from = sourceOf(S, A), mine = from === lc(a.account);
  return layout("", head(cur, tr`Switch wallets in ${name}.`, mine ? [tr`Your ${cur} is at `, mono(a.account), ", the wallet that authorized this validator."] : [tr("You're sending from "), mono(from), ", one of your identity's wallets."]),
    [h("div.card.bad-card", h("p.statehead.bad", icon("alert", "g"), h("span", mono(G.account), mine ? tr` holds no ${cur}.` : tr(" isn't the wallet you're sending from."))), h("p.small.m0", tr`In ${name}, switch to `, mono(from), ", then connect again.")),
      // the connected wallet is one of the identity's too: it can send instead
      !mine && G.account && sourceWallets(S).includes(lc(G.account)) ? h("div.btns.mt16", btn(tr`Send from ${short(G.account)} instead`, { cls: "btn-ghost", on: () => { G.from = lc(G.account); G.msg = null; A.rerender(); } })) : null,
      h("div.btns.mt20", btn(tr("Connect again"), { on: () => connect(S, A, G.wallet) }))],
    walletCard(S, cur, false));
}

// ---------------------------------------------------------------- the form
// The most a transfer's fee can be, as the page shows it: the chain's
// figure, or the higher one a draft came back with since (chain.js checks
// every draft against this, never against the draft's own answer).
const shownMost = (S) => { const G = flow(S), m = units(S.chain.fees.transfer_most); return G.mostSeen != null && G.mostSeen > m ? G.mostSeen : m; };

// What the holder typed, checked as they type: the address, the amount and
// what it all costs. Returns the facts the form and the button need.
export function sendModel(S) {
  const G = flow(S), c = S.chain, a = S.awards;
  const v7 = rulesV7(c);
  const from = sourceOf(S), alt = from !== lc(a.account);
  let to = String(G.to || "").trim();
  // rule version 7: a handle goes to the address the chain names for it
  const hd = v7 && to && !/^0x/i.test(to) ? lookupHandle(to, levelHandles(c)) : null;
  let via = null, viaNote = null;
  if (hd) {
    const t = seen(S, `h:${hd}`), primary = paymentAddress(hd, t);
    if (t === undefined) viaNote = ["dim", "Checking…"];
    else if (t === false) viaNote = ["bad", tr`No identity has the handle ${displayHandle(hd)}.`];
    else if (!primary) viaNote = ["dim", "This validator didn't say where that handle goes. Try again in a moment."];
    else { via = { handle: hd, identity: t }; to = primary; }
  }
  const info = G.addr[to.toLowerCase()];
  // the source's balance: this validator's from Awards, another wallet's asked
  const ab = alt ? seen(S, `bal:${from}`) : null;
  const spend = alt ? (typeof ab === "string" && /^\d+$/.test(ab) ? units(ab) : null) : units(a.spendable);
  // fee mode 1 (sponsorfee.js): the sponsorship worked out for this wallet
  const cover = usedCover(G) && G.cover.key.startsWith(`${from}:`) ? G.cover : null;
  const pr = alt && isAddress(to) ? seen(S, probeKey(from, to, cover)) : null;
  // Sponsored, the bound and the fee grow by the sponsorship's checks: the
  // identity routes' probe says so itself; here, /chain's figures scaled
  // (sponsorfee.js coverMost), or the higher one a draft came back with.
  const W = workOf(c), sf = sponsoredFigures(c), coverW = sf ? sf.work : W + BigInt(SPONSOR_BOUND);
  const scale = (x) => (x * coverW + W - 1n) / W;
  const most = alt ? (pr && typeof pr === "object" ? units(pr.maxFee) : null)
    : cover ? [sf ? sf.most : coverMost(shownMost(S), W.toString()), G.coverSeen].reduce((x, y) => (y != null && y > x ? y : x))
    : shownMost(S);
  const est = cover ? scale(units(c.fees.transfer_estimate)) : units(c.fees.transfer_estimate);
  // what the wallet itself must hold for the fee: none where the
  // sponsorship pays it whatever happens, else the most it can be
  const feeShare = cover && cover.paysFailures ? 0n : most;
  const maxWork = alt ? (pr && typeof pr === "object" ? pr.maxWork : null) : cover ? coverW.toString() : c.fees && c.fees.transfer_max_work;
  // a sponsorship the node is still checking: nothing is weighed or signed until it answers
  const coverChecking = !!(G.cover && G.cover.use && G.cover.checking && G.cover.key.startsWith(`${from}:`));
  const m = { to, typed: String(G.to || "").trim(), via, from, alt, cover, toOk: false, toNote: null, toLower: null, amt: null, amtNote: null, est, most, feeShare, spend, maxWork, ready: false };
  if (viaNote) m.toNote = viaNote;
  else if (to) {
    // rule version 7: a 64-digit account is never a place money goes, said
    // for what the node says it is (records.js intoWords); before it, the
    // address note
    if (v7 && !isAddress(to) && /^0x[0-9a-fA-F]{64}$/.test(to)) m.toNote = ["bad", intoWords(to, { name: () => kindName(seen(S, `k:${lc(to)}`)) })];
    else if (!isAddress(to) && levelHandles(c) && /^@?t-/i.test(to)) m.toNote = ["bad", testHandleFormat()];
    else if (!isAddress(to)) m.toNote = ["bad", v7 && !/^0x/i.test(to) ? "An address is 0x and 40 characters, digits and a to f. A handle is 3 to 15 letters, digits or underscores." : "An address is 0x and 40 characters, digits and a to f."];
    else if (!checksumOk(to)) m.toNote = ["bad", "One letter's case is wrong. Check the address where you copied it."];
    else if (/^0x0{40}$/.test(to)) m.toNote = ["bad", "That's the zero address. Nothing sent there can be spent."];
    else if (lc(to) === from || (!alt && info && info.own)) m.toNote = ["bad", "That's the address you're sending from."];
    else {
      m.toOk = true;
      // typed with capitals (its checksum checked above): the lowercase form the chain keeps
      if (to !== to.toLowerCase()) m.toLower = to.toLowerCase();
      if (via) m.toNote = ["ok", handleWords(via.handle, via.identity)];
      else if (info && info.last_sent) m.toNote = ["ok", `You sent to this address on ${dayDate(Math.floor(info.last_sent / DAY_MS))}.`];
      else if (info && !info.signed) m.toNote = ["dim", "This address hasn't signed anything on the 6529 chain. If it's a contract wallet, it can't send this on."];
      else if (info) m.toNote = ["dim", "You haven't sent to this address before."];
    }
  }
  if (String(G.amt || "").trim()) {
    const p = parseAmount(G.amt);
    if (p.problem) m.amtNote = p.problem;
    // another wallet's balance or its fee not known yet: nothing is checked, nothing signed
    else if (spend === null || most === null || coverChecking) m.amtWait = true;
    else if (p.units + feeShare > spend) {
      m.amtNote = cover && feeShare === 0n ? `This wallet holds ${amount(spend.toString())}, less than that.`
        : cover ? `This wallet holds ${amount(spend.toString())}. This needs ${amount((p.units + most).toString(), { mode: "ceil" })}, so it can pay the fee at its highest if the transfer fails.`
        : `This wallet holds ${amount(spend.toString())}. This needs ${amount((p.units + most).toString(), { mode: "ceil" })} with the fee at its highest.`;
    }
    else m.amt = p.units;
  }
  m.ready = m.toOk && m.amt != null && G.phase === "idle" && !coverChecking;
  // held transfers (held.js): what happens at the recipient, and the limits
  m.hold = holdOf(S, m, !alt && !!(info && info.last_sent));
  if (m.hold.block) m.ready = false;
  return m;
}

function lookUp(S, A, to) {
  const G = flow(S), k = to.toLowerCase();
  if (!isAddress(to) || G.addr[k] !== undefined) return;
  G.addr[k] = null;
  getJson(`/api/v1/address/${to}`).then((v) => { G.addr[k] = v; A.rerender(); }, () => { G.addr[k] = null; });
}

function form(S, A, cur) {
  const G = flow(S), a = S.awards;
  const v7 = rulesV7(S.chain);
  if (v7) {
    sourceOf(S, A);
    for (const w of sourceWallets(S).slice(1)) askBalance(S, A, w);
    const hd = G.to && !/^0x/i.test(String(G.to).trim()) ? lookupHandle(G.to, levelHandles(S.chain)) : null;
    if (hd) askHandle(S, A, hd);
    const typed = String(G.to || "").trim();
    if (/^0x[0-9a-fA-F]{64}$/.test(typed)) askKind(S, A, typed);
  }
  // the sponsorship that pays, worked out while idle; the open wallet's draft keeps its own
  if (G.phase === "idle") G.cover = coverChecked(S, A);
  const m = sendModel(S);
  if (m.toOk) lookUp(S, A, m.to);
  askHold(S, A, m);
  if (m.alt && m.toOk) askProbe(S, A, m.from, lc(m.to), m.cover);
  const name = G.wallet.info.name || "your wallet";
  const busy = G.phase === "drafting" || G.phase === "signing" || G.phase === "sending";
  const maxUnits = m.spend != null && m.feeShare != null && m.spend > m.feeShare ? m.spend - m.feeShare : 0n;
  // who pays the fee, and the switch: a sponsorship's, or the holder's own
  // after a sponsorship was set aside; while the wallet is open, no switch
  const sc = m.cover || (G.cover && G.cover.key.startsWith(`${m.from}:`) ? G.cover : null);
  const coverNode = busy ? (m.cover ? h("p.small.m0.cover", icon("checkc", "g"), tr` Fee paid by ${m.cover.name}'s sponsorship.`) : null) : coverLine(S, A, sc);
  // sponsored, the holder pays the amount and no fee, unless it fails
  const pays = m.cover ? 0n : m.est;
  const ws = sourceWallets(S);
  // rule version 7, an identity of two or more wallets: which one sends
  const pick = v7 && ws.length > 1 ? h("div.fld", h("span.fl", h("span.flname", tr("From"), busy ? icon("lock", "g lockmark") : null)),
    h("div.idchips", ws.map((w) => { const b = w === lc(a.account) ? a.spendable : seen(S, `bal:${w}`); return h("button", { type: "button", class: `idchip mono${w === m.from ? " on" : ""}`, "aria-pressed": w === m.from ? "true" : "false", disabled: busy, onclick: () => { G.from = w; G.msg = null; A.rerender(); } }, short(w), typeof b === "string" && /^\d+$/.test(b) ? h("small", ` · ${amount(b)}`) : null); }))) : null;
  const note = (n) => (n ? h("div", { class: `fnote ${n[0]}` }, icon(n[0] === "ok" ? "checkc" : n[0] === "bad" ? "alert" : "info", "g"), h("span", n[1])) : null);
  // While the wallet is open the fields are locked: what is signed is the
  // checked draft, and the card shows that draft (chain.js).
  const fields = h("div.card.sendcard", pick,
    h("label.fld", { for: "sendto" }, h("span.fl", h("span.flname", "To", busy ? icon("lock", "g lockmark") : null)), h("span", { class: `inp addr${busy ? " locked" : ""}` }, h("textarea#sendto.v.mono", { rows: "1", inputmode: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: v7 ? tr("0x… or a handle") : "0x…", disabled: busy, oninput: (e) => { G.to = e.target.value.includes("-") ? e.target.value.trim() : e.target.value.replace(/\s+/g, ""); A.rerender(); } }, G.to)), note(m.toNote),
      m.toLower ? h("div.fnote.dim", icon("info", "g"), h("span", tr("Your wallet shows it in lowercase: "), h("span.mono", m.toLower))) : null),
    h("label.fld", { for: "sendamount" }, h("span.fl", h("span.flname", tr("Amount"), busy ? icon("lock", "g lockmark") : null), h("span", m.spend != null ? tr`In this wallet ${amount(m.spend.toString())}` : tr("In this wallet…"))),
      h("span", { class: `inp${busy ? " locked" : ""}` }, h("input#sendamount.v.big", { type: "text", inputmode: "decimal", autocomplete: "off", placeholder: "0", value: G.amt, disabled: busy, oninput: (e) => { G.amt = e.target.value; A.rerender(); } }), h("span.unit", cur),
        h("button.chip", { type: "button", disabled: busy || maxUnits === 0n, onclick: () => { G.amt = exact(maxUnits); A.rerender(); } }, tr("Max"))),
      m.amtNote ? note(["bad", m.amtNote]) : m.amtWait ? note(["dim", tr("Checking this wallet's balance and fee…")]) : null),
    // what will happen, in one sentence, then what it costs
    m.ready || (busy && G.checked) ? h("p.small.mt16.m0.sendwhat", { "data-what": "" }, mono((busy && G.checked ? G.checked.to : m.to)), ` gets ${whatAmount(busy && G.checked ? G.checked.amount : m.amt)} ${cur} from `, mono(m.from), ".") : null,
    busy ? null : holdNote(m.hold),
    // once the draft is back, the most is the draft's own maxFee, exactly as
    // signed; before it, the chain's figure rounded up, never below it
    h("dl.costs", h("dt", tr("Fee")), h("dd", tr`About ${fee(m.est.toString())}, `, h("small", tr`at most ${busy && G.checked && G.checked.maxFee != null ? exact(G.checked.maxFee) : m.most != null ? fee(m.most.toString(), true) : "…"}`)),
      coverNode,
      h("dt", tr("They get")), h("dd", m.amt != null ? amount(m.amt.toString()) : "–"),
      h("dt.tot", tr("You pay")), h("dd.tot", m.amt != null ? (m.cover ? amount(m.amt.toString()) : tr`About ${amount((m.amt + m.est).toString(), { mode: "round" })}`) : "–"),
      h("dt", tr("In this wallet after")), h("dd", m.amt != null ? `${m.cover ? "" : "About "}${amount((m.spend - m.amt - pays > 0n ? m.spend - m.amt - pays : 0n).toString())}` : m.spend != null ? amount(m.spend.toString()) : "–"),
      howBox(m.cover
        ? `${m.cover.name}'s sponsorship pays for the work the transfer uses, at the fee when a block takes it: about ${fee(m.est.toString())} now. "At most" is the limit you sign. It is set high so the transfer still goes through if fees climb for a few minutes first.${m.cover.paysFailures ? "" : " If the transfer fails, you pay its fee, never more than the limit."}`
        : tr`You pay for the work the transfer uses, at the fee when a block takes it: about ${fee(m.est.toString())} now. "At most" is the limit you sign. It is set high so the transfer still goes through if fees climb for a few minutes first. You never pay more than the limit.`, null, null, tr("How the fee works"))));
  // The check card, once for each place: beside the form on a wide window,
  // right above the button on a phone (a node can't be in two places).
  const what = busy && G.checked ? G.checked : m.ready ? { amount: m.amt, to: m.to, cover: m.cover } : null;
  const rep = busy ? null : replacingNow(G, m);
  const why = busy ? null : signWhy(S, m, name);
  const check = () => (what ? checkCard(name, cur, what) : null);
  // built once for each slot it shows in: a node has one parent
  const action = () => busy
    ? h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", G.phase === "signing" ? tr`Waiting for ${name}…` : G.phase === "drafting" ? tr("Getting the transfer ready…") : tr("Sending…")),
      h("p.small.dim.m0", G.phase === "signing" ? tr`Check the ${G.checked && G.checked.cover ? "four" : "two"} things on the card, then press Sign there. Nothing is sent until you do.` : tr("Nothing is sent until you sign."))),
      G.phase === "signing" ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { G.req++; Object.assign(G, { phase: "idle", checked: null }); A.rerender(); } }) : null)
    // held transfers (held.js): an address this wallet hasn't sent to, in full, before the wallet opens
    : checkingAddress(G, m) ? addressCheck(m, name, () => { G.addrOk = addressKey(m); G.confirming = null; sign(S, A); }, () => { G.confirming = null; A.rerender(); })
    : rep ? h("div.card.replacecard", { role: "status" }, rep.list.map((n) => noticeLines(n, cur, rep.list.length > 1)),
      // where signing can send it twice, the safe button is the first one:
      // the waiting transfer's own page
      h("div.btns.mt16", rep.list.filter((n) => n.kind === "duplicate").map((n) => btn(tr("See the waiting transfer"), { href: `/awards/send/${n.tx_id}` })),
        btn(tr`Sign in ${name}`, { on: () => { G.replaceOk = rep.key; sign(S, A); }, disabled: !m.ready, cls: rep.list.some((n) => n.kind === "duplicate") ? "btn-ghost" : null }),
        btn(tr("Not now"), { cls: "btn-quiet", on: () => { G.replacing = null; A.rerender(); } })),
      why ? h("p.cap.signwhy", why) : null)
    : walletWait(S, A, name) || h("div.signrow", h("div.btns", btn(tr`Sign in ${name}`, { on: () => sign(S, A), disabled: !m.ready }), btn(tr("Cancel"), { href: "/transactions", cls: "btn-quiet", on: (e) => { if (G.phase === "connecting" && plainClick(e)) endConnect(G); } })), why ? h("p.cap.signwhy", why) : null, h("p.cap", tr("Nothing is sent until you sign.")));
  // While the wallet is open, a phone shows the waiting card and the check
  // card first, so the state reads in the first screen; a wide window keeps
  // them beside and under the form.
  // a draft the whole check refused: one sentence, its reason under Details
  const msg = G.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", G.msg)), G.why && G.whyOf === G.msg ? whyFold(G.why) : null, waitChoices(A, G)) : null;
  // a notice asks whether to sign at all: on a phone it comes before what
  // to check in the wallet, which waits until the holder signs past it
  const waiting = !busy && !rep && !checkingAddress(G, m) && G.phase === "connecting" && !!walletWait(S, A, name);
  const body = busy
    ? [h("div.phone-only.waitfirst", action(), check()), fields, msg, h("div.wide-only", action())]
    : rep ? [fields, msg, action()]
    // a wallet that hasn't answered: on a phone the card comes first too
    : waiting ? [h("div.phone-only.waitfirst", action()), fields, msg, h("div.wide-only", action())]
    : [fields, h("div.phone-only", check()), msg, action()];
  return layout("", head(cur, tr`Send ${cur}.`, LEDE), body, [walletCard(S, cur, true, m.spend), h("div.wide-only", check())]);
}

// What to check in the wallet: the amount as it prints it, the exact whole
// number of base units, and the recipient's last 8 characters (DESIGN 3.1).
function checkCard(name, cur, what) {
  const r = rawParts(what.amount.toString());
  const lead = r.whole === "0" ? "" : r.whole;
  // fee mode 1 (sponsorfee.js): the line that says a sponsorship pays
  return h("div.card.you.checkcard", h("h3", tr`${what.cover ? "Four" : "Two"} things to check in ${name}`), h("p.small", tr`${name} opens a Signature request from this page. Under Message, find these lines.`), h("ol",
    h("li", h("span", h("b", "amount"), " reads:", h("span.raw", h("b", lead), h("span.z", r.text.slice(lead.length))), h("span.rawcap", tr`That's ${exact(what.amount)} ${cur}, written with all 18 of its decimal places.`))),
    h("li", h("span", h("b", "recipient"), tr(" ends in "), h("span.tail", what.to.slice(-8).toLowerCase()), ".")),
    what.cover ? h("li", h("span", h("b", "feeMode"), " reads ", h("span.tail", "1"), `: the fee is paid by ${what.cover.name}'s sponsorship.`)) : null,
    what.cover ? h("li", h("span", h("b", "sponsorRef"), tr(" ends in "), h("span.tail", what.cover.allowanceId.slice(-4)), ": that sponsorship.")) : null),
    // the signed limit, once the draft is back: what the wallet shows as maxFee
    // beside it, what it is expected to cost (the draft's estimate)
    what.maxFee != null ? h("p.feecap", tr`The most it can cost is ${exact(what.maxFee)} ${cur}${what.est != null ? `, and it should cost about ${fee(what.est.toString())}` : ""}. Your wallet shows the most as `, h("b", "maxFee"), ", written with all 18 of its decimal places.") : null);
}

// The earlier transfer a draft takes the place of, when it isn't the same
// transfer sent again: { tx_id, to, amount }, or null.
export function replaced(d, m) {
  const r = d && d.replaces;
  if (!r || typeof r !== "object" || typeof r.tx_id !== "string" || typeof r.to !== "string" || r.amount == null) return null;
  let amt;
  try { amt = units(r.amount); } catch (_) { return null; }
  if (r.to.toLowerCase() === String(m.to).toLowerCase() && amt === m.amt) return null;
  return { kind: "replaces", tx_id: r.tx_id, to: r.to, amount: String(r.amount) };
}
// The earlier transfer, still able to land on another nonce, that has the
// same recipient and amount as the draft (C2's `duplicate_of`): signing
// this one too can send it twice. It may come with `replaces` (C2,
// 8e6bb90c): then both notices show, this one first (notices()).
export function duplicated(d) {
  const r = d && d.duplicate_of;
  if (!r || typeof r !== "object" || typeof r.tx_id !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(r.tx_id) || typeof r.to !== "string" || r.amount == null) return null;
  try { units(r.amount); } catch (_) { return null; }
  return { kind: "duplicate", tx_id: r.tx_id, to: r.to, amount: String(r.amount) };
}
// What the draft's earlier transfers mean, the duplicate first (C2 sends
// both when a new transfer duplicates a held one and also takes a dropped
// one's nonce; chain-node: the holder sees both before the wallet opens).
export function notices(d, m) {
  const list = [duplicated(d), replaced(d, m)].filter(Boolean);
  return list.length ? { list, key: list.map((n) => `${n.kind}:${n.tx_id}`).join(",") } : null;
}
// One notice's words. Stacked, with three transfers on the screen, each
// names its pair ("this one and that one") and the replace says "also"
// ("the two" read as the two earlier ones).
function noticeLines(n, cur, both) {
  const head = n.kind === "duplicate" ? tr("The same transfer is still waiting.") : both ? tr("This transfer also takes the place of an earlier one.") : tr("This transfer takes the place of an earlier one.");
  const body = n.kind === "duplicate"
    ? (both ? " hasn't gone through yet. This one and that one can both go through, so sign only if you mean to send it twice." : " hasn't gone through yet. Both can go through, so sign this one only if you mean to send it twice.")
    : (both ? ` hasn't gone through. Only this one or that one can, so sign only if you no longer need the ${amount(n.amount)}.` : " hasn't gone through. Only one of the two can, so sign this one only if you no longer need that one.");
  return h("div.notice", h("p.statehead", icon("info", "g you"), h("b", head)), h("p.small.m0", tr`Your transfer of ${amount(n.amount)} ${cur} to `, mono(n.to), body));
}
// The notice, while the form still holds the transfer it was drafted for.
const replacingNow = (G, m) => (G.replacing && G.replacing.forTo === String(m.to).toLowerCase() && G.replacing.forAmt === m.amt ? G.replacing : null);

// ---------------------------------------------------------------- the one whole draft check
// Both of Send's routes hand the node's draft to the one whole draft check
// (wallet-api.js checkedDraft) before any wallet sees it: the kind of
// change and its types exactly the chain's; the body exactly the transfer
// asked for; the wallet signing for itself at principal zero, with no
// Auto-approve key; the money line; its own fee, with no sponsor, tip or
// Ethereum read; the chain's rule version; a fee limit at most what the
// page showed and within the chain's fees; the window; and the node's
// clock within ten minutes of this computer's. The wallet then signs the
// typed data the page rebuilt and checked itself, whose digest is the ID
// the page follows, never the node's copy (approveDrafts). A draft that
// isn't the transfer asked for shows one sentence, its reason under
// Details, and nothing is signed.
// The reason, folded under the sentence.
export const whyFold = (why) => h("details.how.mt8", h("summary", tr("Details")), h("p.small.dim", `${String(why).charAt(0).toUpperCase()}${String(why).slice(1).replace(/\.?$/, ".")}`));
const big = (x) => { try { return BigInt(String(x)); } catch (_) { return null; } };
const sameId = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
// The transfer asked for, as the whole check reads it.
const transferAsk = (S, from, to, amt, more = {}) => ({ opType: "BALANCE_TRANSFER", opVersion: 1, principal: null, keyType: 1, signer: lc(from), nonceLane: 0, body: { assetId: lc(S.chain.currency.asset_id), amount: amt.toString(), recipientKind: 2, recipient: addressWord(to), memo: ZERO32 }, ...more });
// The node's draft `d`, in the identity route's shape, checked whole as
// `ask` against `ctx` (draftCtx, with the fee limit the page showed):
// { checked } (frozen, the page's own typed data: the only draft a wallet
// signs here) or { refusal } (refusalOf).
function checkWhole(d, ask, ctx) {
  try { return { checked: checkedDraft(d, ask, ctx) }; } catch (e) { return { refusal: refusalOf(e) }; }
}
// A refusal as the page shows it: the check's own sentence (MISMATCH_WORDS,
// or the clock's own words when this computer's clock and the node's are
// far apart), its reason under Details.
const checkRefusal = (e) => !!(e && (e.mismatch || e.clock));
export const refusalOf = (e, why) => ({ words: (checkRefusal(e) && e.words) || MISMATCH_WORDS, why: why || (checkRefusal(e) && e.detail) || "it isn't a draft this page can read" });
// A press before the page has shown the change's fee limit: the draft is
// made (the node's own refusal, or the fee to show) and nothing is signed,
// since the check holds a draft to the limit shown; the next press signs.
export const FEE_NOT_SHOWN = "This page hasn't shown the fee yet. Sign again in a moment.";
// A browser wallet signs a checked draft's own typed data as `acct`
// (browserSigner): approveDrafts signs no draft this page didn't check.
// Every screen's one way to ask a browser wallet: Send's, Identity's and
// the signing rules'.
export async function signChecked(w, acct, ck) {
  const [[entry]] = await approveDrafts([ck], [{ signer: browserSigner(w.provider, acct) }]);
  return entry.sig;
}
const walletSigns = (G, ck) => signChecked(G.wallet, G.account, ck);
// Why a draft's number can't be this transfer's: { why } (the check's
// sentence, the reason under Details), { wait } (calm words: nothing is
// signed, and nothing is wrong), or null. The node takes the lowest number
// no transfer it holds is on, and says when that is the number of an
// earlier transfer it let go (`replaces`). A number this browser saw used
// is stale. A number of its own change still on its way is that change's,
// unless the draft names that very change as the one it takes the place
// of; and the change it names must be this browser's own, in this
// namespace, on this number. One this browser has no record of (another
// browser of the same wallet sent it) may still go out: this one waits.
// `duplicate_of` (the same transfer on another number) is a notice only,
// and licenses no number.
// (A number this browser saw used: pending.js staleWhy, which the other
// screens' drafts ask too.)
export { staleWhy };
export const ELSEWHERE_WAIT = "An earlier transfer from this wallet, sent from another browser, holds this number. Send this one from that browser, or once that transfer can no longer go out, within the hour.";
function numberWhy(S, d, hd) {
  const stale = staleWhy(S, hd);
  if (stale) return { why: stale };
  const space = spaceOfHeader(hd), n = big(hd.nonce);
  const { all, live } = sentIn(S, space);
  const r = d.replaces != null ? d.replaces : null;
  const holder = live.get(n.toString());
  if (r !== null) {
    const named = r && typeof r === "object" && typeof r.tx_id === "string" && /^0x[0-9a-fA-F]{64}$/.test(r.tx_id) ? r.tx_id : null;
    const rec = named ? all[lc(named)] : null;
    // nothing of this browser's on that number: another browser's transfer may hold it
    if (named && !rec && !holder) return { wait: ELSEWHERE_WAIT };
    if (!rec || rec.space !== space || rec.nonce == null || big(rec.nonce) !== n) return { why: "it takes the place of a transfer this browser didn't send on that number" };
  }
  if (holder && !(r && sameId(r.tx_id, holder))) return { why: "it takes the number of your earlier change that is still on its way" };
  return null;
}
const refuse = (G, r) => Object.assign(G, { phase: "idle", checked: null, msg: r.words, why: r.why, whyOf: r.words });

async function sign(S, A) {
  const G = flow(S);
  const m = sendModel(S);
  if (!m.ready) return;
  // held transfers (held.js): a first-time address is confirmed first
  if (needsAddressCheck(G, m)) { G.confirming = addressKey(m); return A.rerender(); }
  if (m.alt) return signFrom(S, A, m);
  // the number this press signs is held for it until it returns (rules.js)
  const token = {};
  try { return await signing(S, A, m, token); } finally { freeNumbers(S, token); }
}
async function signing(S, A, m, token) {
  const G = flow(S), c = S.chain;
  const req = ++G.req;
  const name = G.wallet.info.name || "your wallet";
  const cover = m.cover;
  Object.assign(G, { phase: "drafting", msg: null, why: null, checked: { amount: m.amt, to: m.to, cover } });
  A.rerender();
  let d;
  try {
    // fee mode 1 names the sponsorship's allowance; the node runs its checks first
    d = await postJson("/api/v1/transfers/draft", { to: m.to, amount: m.amt.toString(), ...coverLocalFields(cover) });
  } catch (e) {
    if (G.req !== req) return;
    const off = coverRefused(S, cover, e);
    Object.assign(G, { phase: "idle", checked: null, msg: off ? coverWords(cover, off) : e && e.data && e.data.words ? e.data.words : e && e.status === 503 ? tr("This validator didn't answer in time. Nothing was sent. Try again in a minute.") : tr("This validator couldn't prepare the transfer. Nothing was sent. Try again in a moment.") });
    return A.rerender();
  }
  if (G.req !== req) return;
  // Everything from here to the wallet is checked, and nothing in it can
  // leave the page locked: a draft this page can't read is refused.
  let refusal = null, whole, number = null;
  try {
    if (!d || typeof d !== "object" || typeof d.draft_id !== "string" || !d.typed_data || typeof d.typed_data !== "object" || typeof d.tx_id !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(d.tx_id)) throw new Error("shape");
    // Fees rose since the page showed its highest: show the new one first.
    if (d.fee != null) {
      const dm = units(d.fee.most);
      if (dm > m.most) {
        // sponsored, the higher figure is the sponsored one's
        Object.assign(G, { phase: "idle", checked: null, ...(cover ? { coverSeen: dm } : { mostSeen: dm }), msg: tr`Fees went up while you filled this in. The fee can now be as much as ${fee(d.fee.most, true)}. Check it, then sign again.` });
        return A.rerender();
      }
    }
    // the one whole check, at most the fee the page showed and the work a
    // transfer needs (the page's figure: a sponsored one's includes the
    // sponsorship's reads; else the chain's, else a transfer's most), with a
    // transfer's size since this route gives no bytes; the sponsorship's fee
    // mode and allowance asked when one pays; then its number
    const ctx = draftCtx(S, { mostFee: m.most.toString(), sizeBytes: TRANSFER_BYTES_MOST, maxWork: m.maxWork != null ? m.maxWork : c.fees && c.fees.transfer_max_work != null ? c.fees.transfer_max_work : MAX_TRANSFER_WORK });
    whole = checkWhole(fromTransferDraft(d), transferAsk(S, G.account, m.to, m.amt, coverFields(cover)), ctx);
    refusal = whole.refusal || null;
    // the sponsorship the draft names is the one shown, paying a failure as
    // the page said; else it is set aside, whatever else the check refused,
    // so the next draft is the wallet's own
    const payer = coverPayerProblem(cover, d);
    if (payer) dropCover(S, cover);
    if (payer && !refusal) refusal = refusalOf(null, payer);
    if (!refusal) number = numberWhy(S, d, whole.checked.typedData.message.header);
    if (number && number.why) refusal = refusalOf(null, number.why);
  } catch (_) {
    refuse(G, refusalOf(null));
    return A.rerender();
  }
  if (refusal) {
    refuse(G, refusal);
    return A.rerender();
  }
  if (number && number.wait) { Object.assign(G, { phase: "idle", checked: null, msg: number.wait }); return A.rerender(); }
  // held transfers (held.js): signed again after 0x290E, it takes the refused one's place;
  // a place another transaction of this wallet has taken is let go, since the refused one can never go through then
  const kept = placeFor(G, m);
  if (!samePlace(d.typed_data, kept)) {
    const f = await placeFate(S, kept);
    if (G.req !== req) return;
    if (placeOutcome(S, A, kept, f)) return;
    G.resign = null;
  }
  // This wallet's other changes at principal zero that this route can't
  // see: one still on its way whose number this browser doesn't know (a
  // merge's Finish, a change from the Identity page), a request this
  // browser keeps unsent, or another press in any tab. The transfer waits
  // for them (pending.js nextNonce), and holds the node's number for this
  // press, as one across the tabs (reserveAt). Its own transfers on their
  // way were checked above (numberWhy).
  const dh = whole.checked.typedData.message.header;
  const own = { op: "BALANCE_TRANSFER", principal: null, signer: G.account };
  const next = nextNonce(S, own, dh, 1, () => A.rerender());
  const held = next.wait ? next : await reserveAt(S, own, dh, { token, F: G, req }, { sentOk: true, since: dh.nonce });
  if (G.req !== req) return;
  if (held.wait) { Object.assign(G, { phase: "idle", checked: null, msg: waitNote(G, held) }); return A.rerender(); }
  // A transfer that takes the place of an earlier one this validator's queue
  // let go before it reached a block (the draft's `replaces`): only one of
  // the two can go through. Or the same transfer, still able to land on
  // another nonce (`duplicate_of`): both can. Either way the holder reads it
  // before the wallet opens, and signs again to go on. A resend on the
  // dropped one's own nonce needs no word. The next draft is checked the
  // same way, so an expired draft, or an earlier transfer that went through
  // meanwhile, is never signed past.
  // the holder goes on only past the very notices shown: the same earlier
  // transfers, each in the same role
  const was = notices(d, m);
  if (was && G.replaceOk !== was.key) {
    Object.assign(G, { phase: "idle", checked: null, replacing: { ...was, forTo: m.to.toLowerCase(), forAmt: m.amt } });
    return A.rerender();
  }
  Object.assign(G, { replacing: null, replaceOk: null });
  const ck = whole.checked, hd = ck.typedData.message.header;
  G.checked = { ...G.checked, maxFee: units(String(hd.maxFee)), est: d.fee && d.fee.estimate != null ? units(d.fee.estimate) : m.est };
  let signature;
  try {
    G.phase = "signing";
    A.rerender();
    signature = await walletSigns(G, ck);
  } catch (e) {
    if (G.req !== req) return;
    Object.assign(G, { phase: "idle", checked: null, msg: e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was sent.` : tr`${name} didn't sign. Nothing was sent.` });
    return A.rerender();
  }
  if (G.req !== req) return;
  G.phase = "sending";
  A.rerender();
  // kept with its number while it is on its way (pending.js): the next
  // draft from this wallet never takes it unless it names this one
  const until = Number(hd.expiresAt);
  const note = () => noteSent(S, ck.txId, { op: "SEND", at: nodeNow(S), until, space: spaceOfHeader(hd), nonce: String(hd.nonce) });
  try {
    const r = await postJson("/api/v1/transfers", { draft_id: d.draft_id, signature });
    note();
    Object.assign(G, { phase: "idle", amt: "", msg: null, checked: null, resign: null });
    A.go(`/awards/send/${r.id}`);
  } catch (e) {
    // Only the node's own refusal, with its code, means nothing went out.
    if (e && e.status === 409 && e.data && e.data.code) {
      const again = refusalCode(e) === SIGNED_BEFORE_HOLD;
      if (again) keepPlace(G, m, d.typed_data, d.tx_id);
      else if (placeGone(e)) G.resign = null;
      const off = again ? null : coverRefused(S, cover, e);
      Object.assign(G, { phase: "idle", checked: null, msg: again ? SIGN_AGAIN : off ? coverWords(cover, off) : e.data.words || tr("This validator refused the transfer. Nothing was sent.") });
      return A.rerender();
    }
    // Signed but unanswered: it may have gone out, and a block can take it
    // until it expires. Follow it by its ID (checked as the digest the
    // wallet signed) until then, and keep the form from sending it twice.
    note();
    follow(S, ck.txId, { at: nodeNow(S), until });
    Object.assign(G, { phase: "idle", amt: "", msg: null, checked: null, resign: null });
    A.go(`/awards/send/${ck.txId}`);
  }
}

// What became of the transfer refused 0x290E whose place a new draft
// didn't take (L4 and SHOULD 3), by its own row and the chain's
// finality, never by the wall clock alone:
// - "final": a final block holds it: it went through.
// - "failed": it failed in a final block: only its fee was paid, and its
//   number is used, so the place goes and the amount stays.
// - "failed_pending": it failed in a block that isn't final yet, which can
//   still leave the chain: kept until it is.
// - "in_block": a block holds it, not final yet: kept, its page opened.
// - "gone": the node says no block holds it (a 404, or a row not in a
//   block) and the chain's final blocks reach past its expiry: a block can
//   take a transaction only before its expiresAt, and none of those blocks
//   can change now, so it can never land; the place goes, whatever took
//   its number.
// - "kept": anything else, until then; `error` when the node couldn't be
//   asked (only a 404 or a row says it isn't in a block).
// Nothing else lets a place go: a row's lane isn't known (a held payment
// drafts transfers on lane 3), and another operation of the wallet (a
// claim, an escrow, a sponsorship) can take the same lane-0 number.
const IN_BLOCK = ["in_block", "final", "failed"];
export async function placeFate(S, place) {
  if (!place) return { fate: "gone" };
  if (!place.tx) return { fate: "kept" };
  // the chain's final point as it stood before the node was asked, so it is never newer than the answer
  const fin = S && S.chain && S.chain.finalized ? Number(S.chain.finalized.time) : NaN;
  let t;
  try {
    t = await getJson(`/api/v1/chain/tx/${place.tx}`);
  } catch (e) {
    if (!(e && e.status === 404)) return { fate: "kept", error: true };
    t = null;
  }
  if (t && IN_BLOCK.includes(t.state) && t.block) {
    if (t.state === "final") return { fate: "final", tx: t };
    // a failure counts only in a final block: a block that isn't final yet can still leave the chain
    if (t.state === "failed") return { fate: t.block.final === true ? "failed" : "failed_pending", tx: t };
    return { fate: "in_block", tx: t };
  }
  return Number.isFinite(fin) && place.until && fin >= place.until ? { fate: "gone" } : { fate: "kept" };
}
// The usual minutes from a block to its finality (/chain's final_after_ms).
const finalMinutes = (S) => { const ms = Number(S && S.chain && S.chain.final_after_ms); return ms > 0 ? Math.max(1, Math.round(ms / 60000)) : 10; };
// What the page does with a fate that isn't "gone": true when it handled
// it (nothing is signed now).
function placeOutcome(S, A, place, f) {
  const G = flow(S);
  if (f.fate === "final") {
    // it went through: its page, the form cleared, nothing new signed
    Object.assign(G, { phase: "idle", checked: null, msg: null, amt: "", resign: null });
    if (A.flash) A.flash(tr("The transfer you signed before went through after all, so nothing new was signed."));
    A.go(`/chain/tx/${place.tx}`);
    return true;
  }
  if (f.fate === "failed") {
    // its number is used and nothing moved: the place goes, the amount stays, and it can be signed again
    Object.assign(G, { phase: "idle", checked: null, resign: null, msg: tr("Your earlier transfer failed in its block: only its fee was paid, nothing moved. Sign again to send it.") });
    A.rerender();
    return true;
  }
  // Failed, its fee paid, as soon as it is in a block; a new one waits for
  // that block to be final, since a block that isn't kept puts it back in
  // the pool, where it could still go through
  if (f.fate === "failed_pending") {
    Object.assign(G, { phase: "idle", checked: null, msg: tr`Your earlier transfer failed in its block: only its fee was paid, nothing moved. You can send it again once that block is final, in about ${finalMinutes(S)} minutes.` });
    A.rerender();
    return true;
  }
  // done once in a block with its result, with the note until it is final
  // (txstate.js); in a block with no result recorded, only that
  if (f.fate === "in_block") {
    Object.assign(G, { phase: "idle", checked: null, msg: null });
    const eta = f.tx && f.tx.final_eta ? here(sec(f.tx.final_eta)) : null;
    const ok = !!(f.tx && f.tx.result && f.tx.result.ok === true);
    if (A.flash) A.flash(ok ? tr`The transfer you signed before went through after all, so nothing new was signed. ${finalNote(eta)}.` : tr`Your earlier transfer is in a block, so nothing new was signed. ${finalNote(eta)}.`);
    A.go(`/chain/tx/${place.tx}`);
    return true;
  }
  if (f.fate === "kept") {
    Object.assign(G, { phase: "idle", checked: null, msg: f.error ? tr("This validator couldn't check your earlier transfer, so nothing was sent. Try again in a minute.") : lostPlace(S, place) });
    A.rerender();
    return true;
  }
  return false;
}
// Whether the chain's final blocks are behind: /chain says it stalled, or
// its last final block is more than three of its usual times behind the
// head (its own stall line).
const finalBehind = (S) => {
  const c = S && S.chain;
  if (!c) return false;
  if (c.state === "stalled") return true;
  const ms = Number(c.final_after_ms), head = c.head && Number(c.head.time), fin = c.finalized && Number(c.finalized.time);
  return ms > 0 && Number.isFinite(head) && Number.isFinite(fin) && head - fin > 3 * ms;
};
// LOST_PLACE, with when the refused one can't land any more: once the
// chain's blocks past its expiry are final.
export const lostPlace = (S, place) => (place && place.until
  ? finalBehind(S)
    ? tr`${LOST_PLACE} Once the chain's blocks past ${here(sec(place.until))} are final, the refused one can't go through any more, and it can be sent then. The chain's final blocks are behind right now, so that may take longer than usual.`
    : tr`${LOST_PLACE} Once the chain's blocks past ${here(sec(place.until))} are final, usually about ${finalMinutes(S)} minutes after it, the refused one can't go through any more, and it can be sent then.`
  : LOST_PLACE);

// A transfer from another wallet of the identity (rule version 7): drafted
// through the identity routes, checked as a transfer from that wallet to
// that address before the wallet sees it, sent, and followed on its own
// page (/identity/tx/{id}).
async function signFrom(S, A, m) {
  // its number is chosen after its draft, stacked after this browser's own
  // changes from that wallet, or it waits for one unsent (pending.js); held
  // for this press until it returns, so no other press in any tab takes it
  const token = {};
  try { return await signingFrom(S, A, m, token); } finally { freeNumbers(S, token); }
}
async function signingFrom(S, A, m, token) {
  const G = flow(S), c = S.chain;
  // a change of that wallet at principal zero holding a number unsent (a
  // held merge or join, a press in any tab): it waits, and nothing is
  // drafted (pending.js unsentWait); a request this browser keeps is
  // weighed after the draft, against the node's next number
  const unsent = unsentWait(S, { op: "BALANCE_TRANSFER", principal: null, signer: m.from }, token, () => A.rerender());
  if (unsent) { G.msg = unsent; return A.rerender(); }
  const req = ++G.req;
  const name = G.wallet.info.name || "your wallet";
  const cover = m.cover;
  Object.assign(G, { phase: "drafting", msg: null, why: null, checked: { amount: m.amt, to: m.to, cover } });
  A.rerender();
  // drafted at the node's number, then again at a higher one when this
  // browser's own changes hold it (pending.js reserveNumbers), the number
  // asked for then checked in the draft. A transfer signed again after
  // 0x290E takes the refused one's place: its number asked from the start
  // (held.js). The sponsorship's fee mode and allowance when one pays.
  // `since`: the node's own next number, from the first draft
  const place = placeFor(G, m);
  let d, whole, nonce = place ? String(place.nonce) : null, since = null;
  for (;;) {
    try {
      const r = await postJson(`${ID_API}/draft`, { ...altRequest(S, m.from, m.to, m.amt), ...coverFields(cover), ...(nonce !== null ? { nonce, nonceLane: place && nonce === String(place.nonce) ? Number(place.lane) : 0 } : {}) });
      d = r && r.data;
    } catch (e) {
      if (G.req !== req) return;
      const off = coverRefused(S, cover, e);
      Object.assign(G, { phase: "idle", checked: null, msg: off ? coverWords(cover, off) : refusalWords(e) });
      return A.rerender();
    }
    if (G.req !== req) return;
    let refusal = null, number = null;
    try {
      if (!d || typeof d !== "object" || !d.typedData || typeof d.txId !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(d.txId)) throw new Error("shape");
      const dm = d.fee && d.fee.maxFee != null ? units(String(d.fee.maxFee)) : null;
      if (dm !== null && dm > m.most) {
        // fees rose since the page showed its limit: show the new one first
        const L = G.look || (G.look = {});
        L[probeKey(m.from, m.to, cover)] = { at: Date.now(), value: { maxFee: dm.toString(), maxWork: String(d.fee.maxWork) } };
        Object.assign(G, { phase: "idle", checked: null, msg: tr`Fees went up while you filled this in. The fee can now be as much as ${fee(dm.toString(), true)}. Check it, then sign again.` });
        return A.rerender();
      }
      // the one whole check, at most the fee and work the page showed (this
      // wallet's own figures), the number when one was asked, the
      // sponsorship's fee mode and allowance when one pays; then its number
      const lane = place && nonce === String(place.nonce) ? Number(place.lane) : 0;
      whole = checkWhole(d, transferAsk(S, m.from, m.to, m.amt, { ...coverFields(cover), ...(nonce !== null ? { nonce, nonceLane: lane } : {}) }), draftCtx(S, { mostFee: m.most.toString(), ...(m.maxWork != null ? { maxWork: m.maxWork } : {}) }));
      refusal = whole.refusal || null;
      // who pays, as the draft says (feePayer): the sponsorship shown, paying
      // a failure as the page said; else it is set aside, whatever else the
      // check refused, so the next draft is the wallet's own
      const payer = coverPayerProblem(cover, d);
      if (payer) dropCover(S, cover);
      if (payer && !refusal) refusal = refusalOf(null, payer);
      if (!refusal) number = numberWhy(S, d, whole.checked.typedData.message.header);
      if (number && number.why) refusal = refusalOf(null, number.why);
    } catch (_) {
      refuse(G, refusalOf(null));
      return A.rerender();
    }
    if (refusal) {
      refuse(G, refusal);
      return A.rerender();
    }
    if (number && number.wait) { Object.assign(G, { phase: "idle", checked: null, msg: number.wait }); return A.rerender(); }
    const hd = whole.checked.typedData.message.header;
    const spec = { op: "BALANCE_TRANSFER", principal: null, signer: m.from };
    if (nonce !== null) {
      // a number asked for: never one another change here holds
      const held = await reserveAt(S, spec, hd, { token, F: G, req }, { since });
      if (G.req !== req) return;
      if (held.wait) { Object.assign(G, { phase: "idle", checked: null, msg: waitNote(G, held) }); return A.rerender(); }
      break;
    }
    const next = await reserveNumbers(S, spec, hd, 1, { token, F: G, req }, () => A.rerender());
    if (G.req !== req) return;
    if (next.wait) { Object.assign(G, { phase: "idle", checked: null, msg: waitNote(G, next) }); return A.rerender(); }
    if (big(next.nonces[0]) === big(hd.nonce)) break;
    nonce = next.nonces[0];
    since = hd.nonce;
  }
  if (!samePlace(d.typedData, place)) {
    const f = await placeFate(S, place);
    if (G.req !== req) return;
    if (placeOutcome(S, A, place, f)) return;
    G.resign = null;
  }
  const ck = whole.checked, hd = ck.typedData.message.header;
  G.checked = { ...G.checked, maxFee: units(String(hd.maxFee)), est: m.est };
  // the wallet still connected is the one sending (the holder may have switched meanwhile)
  if (lc(G.account) !== m.from) {
    Object.assign(G, { phase: "idle", checked: null, msg: tr`${name} is on ${short(G.account)} now. Switch back to ${short(m.from)}, then sign again. Nothing was sent.` });
    return A.rerender();
  }
  let sig;
  try {
    G.phase = "signing";
    A.rerender();
    sig = normalizeSig(await walletSigns(G, ck));
  } catch (e) {
    if (G.req !== req) return;
    Object.assign(G, { phase: "idle", checked: null, msg: e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was sent.` : tr`${name} didn't sign. Nothing was sent.` });
    return A.rerender();
  }
  if (G.req !== req) return;
  if (!sig) { Object.assign(G, { phase: "idle", checked: null, msg: tr`${name} gave a signature the chain can't use. Nothing was sent.` }); return A.rerender(); }
  G.phase = "sending";
  A.rerender();
  const until = Number(hd.expiresAt);
  // a failure's fee: the sponsorship's where it pays one, else this wallet's
  const rec = { op: "SEND", what: `${amount(m.amt.toString())} to ${short(m.to)}`, payer: cover && cover.paysFailures ? "sponsor" : "wallet", ...(cover ? { sponsorName: cover.name } : {}), at: nodeNow(S), until, space: spaceOfHeader(hd), nonce: String(hd.nonce) };
  try {
    // kept and followed by the ID the page computed and the wallet signed,
    // never one the node answers
    await postJson(`${ID_API}/submit`, { unsigned: d.unsigned, signatures: [{ role: 0, keyType: 1, sig }] });
    const id = lc(ck.txId);
    rememberChange(S, id, rec);
    noteSent(S, id, rec);
    Object.assign(G, { phase: "idle", amt: "", msg: null, checked: null, resign: null });
    A.go(`/identity/tx/${id}`);
  } catch (e) {
    if (G.req !== req) return;
    // the answer didn't arrive: it may have gone out, and its page follows it
    if (lostAnswer(e)) {
      rememberChange(S, ck.txId, rec);
      noteSent(S, lc(ck.txId), rec);
      Object.assign(G, { phase: "idle", amt: "", msg: null, checked: null });
      return A.go(`/identity/tx/${lc(ck.txId)}`);
    }
    const again = refusalCode(e) === SIGNED_BEFORE_HOLD;
    if (again) keepPlace(G, m, d.typedData, d.txId);
    else if (placeGone(e)) G.resign = null;
    const off = again ? null : coverRefused(S, cover, e);
    Object.assign(G, { phase: "idle", checked: null, msg: again ? SIGN_AGAIN : off ? coverWords(cover, off) : refusalWords(e) });
    A.rerender();
  }
}

// ---------------------------------------------------------------- after signing
const STEP = (cls, title, when) => h("div", { class: `step ${cls}` }, h("span.dot", cls === "done" || cls === "ok-final" ? icon("check", "") : null), h("b", title), h("span", when));
// After its expiry, the time a block that took it needs to show here.
const MARGIN_MS = 180000;
// A block this old that isn't final yet is late (final takes about 10 minutes).
const LATE_MS = 900000;
// The longest a draft stays valid (chain.js): the bound when the expiry is unknown.
const LONGEST_MS = 3660000;

// The transfers being followed after an unanswered send, kept for this tab
// in sessionStorage too, so a reload inside the hour still says when it can
// go out. Storage can be off; the page then keeps them in memory only.
// The node's clock as the page knows it, in ms (app.js S.now(): the
// status's now plus the time elapsed since it was read, so a browser clock
// that is off cancels out). The draft's start and expiry, a block's time
// and a transfer's window are all the node's or the chain's times, so the
// page compares them with this, never with the browser's own clock: a
// phone a minute slow would refuse every transfer (chain.js allows a start
// time from 10 min before to 60 s after now). Without S.now (page tests),
// the browser's clock.
export const nodeNow = (S) => Math.round((S && typeof S.now === "function" ? S.now() : Date.now() / 1000) * 1000);
const FOLLOW_KEY = "validator.send.follow";
const readFollows = () => {
  try { const v = JSON.parse(window.sessionStorage.getItem(FOLLOW_KEY) || "{}"); return v && typeof v === "object" ? v : {}; } catch (_) { return {}; }
};
function follow(S, id, rec) {
  (S.sendCheck || (S.sendCheck = {}))[id] = rec;
  try {
    const all = readFollows(), now = nodeNow(S);
    for (const k of Object.keys(all)) if (!(all[k] && Number(all[k].until) + MARGIN_MS > now)) delete all[k];
    all[id] = rec;
    window.sessionStorage.setItem(FOLLOW_KEY, JSON.stringify(all));
  } catch (_) { /* storage off */ }
}
function followed(S, id) {
  const mem = (S.sendCheck || {})[id];
  if (mem) return mem;
  const rec = readFollows()[id];
  return rec && Number.isFinite(rec.at) && Number.isFinite(rec.until) ? rec : null;
}

function status(S, A, cur, id) {
  const t = (S.sendTx || {})[id];
  const asked = followed(S, id);
  if (t === undefined && !asked) return h("p.loading", tr("Reading the transfer…"));
  // a followed transfer the node can't show, or can't be asked about yet
  if ((t === null || t === undefined) && asked) {
    const at = typeof asked === "number" ? asked : asked.at;
    const until = typeof asked === "object" && Number.isFinite(asked.until) && asked.until > 0 ? asked.until : at + LONGEST_MS;
    // seen in a block this page no longer finds: that block wasn't kept
    // (txstate.js); this page can't make sure it didn't go through
    // (a transaction this tab saw final is no block that wasn't kept)
    const sb = seenBlock(memo(S), id);
    if (sb && !sb.final && t === null) return nodeNow(S) < until ? answer(cur, `${WAITING}.`, blockWaitNote(until, nodeNow(S), (ms) => here(sec(ms)))) : answer(cur, tr("Your transfer hasn't shown up yet."), NOT_KEPT_CHECK);
    if (nodeNow(S) < until + MARGIN_MS) return answer(cur, tr("Your transfer hasn't shown up yet."), tr`It can still go out until ${here(sec(until))}. Don't send it again before then. This page checks every few seconds.`);
    // Past the window, only the node's own answer (404) says it didn't go
    // out: unasked, a block may have taken it while the node was away.
    if (t === undefined) return answer(cur, tr("This validator hasn't answered yet."), tr`The transfer expired at ${here(sec(until))}. This page says whether it went out once the validator answers.`);
    return answer(cur, tr("This transfer didn't go out."), tr`It expired at ${here(sec(until))} without reaching a block, so nothing was sent and no fee was paid.`, btn(tr("Back to Send"), { href: "/transactions/send" }));
  }
  if (t === null) return answer(cur, tr("No such transfer here."), tr("This validator has no transfer with that ID."), btn(tr`Back to ${tr(BALANCE_TAB)}`, { href: "/account", cls: "btn-ghost" }));
  // Done once in a block with a result recorded, final or not; a block that
  // held it and wasn't kept, said plainly (txstate.js). Its row names no
  // block's root, so this page can't make sure it didn't go through: past
  // its expiry it says to look for it first.
  const until = asked && typeof asked === "object" && Number.isFinite(asked.until) && asked.until > 0 ? asked.until : null;
  const done = (t.state === "in_block" || t.state === "final") && t.result_recorded !== false;
  const after = afterWords(memo(S), rowAfterBlock(memo(S), { ...t, block: t.height != null ? { height: t.height } : null }, { own: true, until }), t.id, { now: nodeNow(S), at: (ms) => here(sec(ms)) });
  const c = S.chain, a = S.awards;
  const amt = `${amount(t.amount)} ${cur}`;
  const from = a && a.account ? h("span", tr("From "), mono(a.account)) : "";
  // A final row this computer rebuilt from stored blocks after its records
  // were lost (C2's L1): the block is final, but whether the transfer went
  // through and its fee weren't kept, so the page claims neither.
  const unrecorded = t.state === "final" && t.result_recorded === false;
  const by = t.fee_paid_by && typeof t.fee_paid_by === "object" && isAddress(String(t.fee_paid_by.sponsor)) ? { sponsor: lc(t.fee_paid_by.sponsor), mode: Number(t.fee_paid_by.mode) } : null;
  const kv = h("div.card.txcard", h("dl.kv", h("dt", "To"), h("dd", mono(t.counterparty)), h("dt", tr("Amount")), h("dd", amt),
    h("dt", tr("Fee")), h("dd", unrecorded ? tr("Not kept") : t.fee ? `${fee(t.fee)} ${cur}` : tr`at most ${fee(t.max_fee, true)} ${cur}`),
    // fee mode 1 or 2 (node-api's fee_paid_by): whose sponsorship paid it
    by ? h("dt", tr("Fee paid by")) : null, by ? h("dd", mono(by.sponsor), by.mode === 2 ? "" : tr("'s sponsorship")) : null,
    // in a block, its page on Chain (the block explorer, rc.19)
    h("dt", tr("Transfer ID")), h("dd", h("a.mono", { href: `/chain/tx/${String(t.id).toLowerCase()}`, "data-nav": "" }, short(t.id)))));
  const back = h("div.btns.mt24.txbtns", btn(tr`Back to ${tr(BALANCE_TAB)}`, { href: "/account", cls: "btn-ghost" }), done ? btn(tr("Send more"), { href: "/transactions/send", cls: "btn-quiet" }) : null);
  const inBlock = t.height != null ? `${here(sec(t.time))}, block ${t.height.toLocaleString("en-US")}` : "";
  if (unrecorded) {
    return [h("div", { "data-answer": "" }, h("div.eyebrow1.mb12", h("span.label", tr("Send")), h("span.tag.final", tr("Final"))), h("h1.h1.mb12", tr("This transfer is in a final block.")),
      h("p.lede", tr("This computer rebuilt its records from stored blocks, so it lost this transfer's result and fee.")),
      // the balance is the chain's own, so it holds either way
      nothingToDo(tr("Your balance is right either way."))),
    h("div.steps.txsteps", STEP("done", tr("Signed"), from), STEP("done", tr("In a block"), inBlock), STEP("ok-final", tr("Final"), t.final_time != null ? here(sec(t.final_time)) : "")), kv, back];
  }
  if (done) {
    // until final, the note: its estimate, or late once that has passed
    // (the node drops its estimate then) or, without one, once the block
    // is more than 15 minutes old: never a time in the past
    const fin = t.state === "final", eta = !fin && t.final_eta ? here(sec(t.final_eta)) : null;
    const late = !fin && !eta && t.time != null && nodeNow(S) - t.time > LATE_MS;
    const note = fin ? null : late ? tr("Becoming final is taking longer than usual.") : `${finalNote(eta)}.`;
    return [h("div", { "data-answer": "" }, h("div.eyebrow1.mb12", h("span.label", tr("Send")), h("span.tag.final", DONE)), h("h1.h1.mb12", tr`${amt} sent.`), h("p.lede", mono(t.counterparty), tr(" has it."), note ? ` ${note}` : "")),
      // When it became final is the timeline's last step, beside the chip
      // (14 Nov: "final" said three times).
      // a rebuild doesn't know when a block became final (C2, L-a1): no time
      h("div.steps.txsteps", STEP("done", tr("Signed"), from), STEP("done", tr("In a block"), inBlock), fin ? STEP("ok-final", tr("Final"), t.final_time != null ? here(sec(t.final_time)) : "") : STEP("now", tr("Final"), eta ? tr`About ${eta}` : "")), kv, back];
  }
  // in a block that wasn't kept: waiting for a later one, or past its
  // expiry, to look for it before sending it again
  if (after && t.state === "waiting_for_block" && !t.error) {
    return [h("div", { "data-answer": "" }, h("div.eyebrow1.mb12", h("span.label", tr("Send")), after.label ? h("span.tag", after.label) : null), h("h1.h1.mb12", tr`${amt} is on its way.`), h("p.lede", after.note), after.label ? nothingToDo(tr("You can close this page.")) : null),
      h("div.steps.txsteps", STEP("done", tr("Signed"), from), STEP("now", tr("In a block"), tr("Waiting")), STEP("", tr("Final"), "")), kv, back];
  }
  // Waiting, but this validator's queue dropped it for a reason every
  // queue shares, with why (`error`): fees rose past its limit, the wallet
  // no longer held enough, or its hour ran out. The node keeps it waiting
  // until the chain's time ends it, since a block may still take it; the
  // page says plainly that it was dropped or expired.
  const left = t.state === "waiting_for_block" && t.error ? t.error : null;
  if ((t.state === "waiting_for_block" && !left) || t.state === "in_block") {
    const eta = t.final_eta ? here(sec(t.final_eta)) : null;
    // The node drops its estimate once its time passes it with the block not
    // yet final (C2): late, so no time, and never one in the past. Without
    // an estimate, a block more than 15 minutes old is late too.
    const late = t.state === "in_block" && !eta && t.time != null && nodeNow(S) - t.time > LATE_MS;
    const alone = c && c.state === "no_peers";
    // an earlier change of this wallet, sent from this browser, that won't
    // go out: its number comes first, so this one waits behind it until a
    // next change takes that number (pending.js gapWords)
    const gap = t.state === "waiting_for_block" ? gapWords(S, id) : null;
    return [h("div", { "data-answer": "" }, h("div.eyebrow1.mb12", h("span.label", tr("Send"))), h("h1.h1.mb12", tr`${amt} is on its way.`),
      h("p.lede", t.state === "in_block" ? (late ? tr("It's in a block. Becoming final is taking longer than usual.") : tr`It's in a block. ${finalNote(eta)}.`) : gap || (alone ? tr("No other validator is connected, so it waits here. It goes out when one connects.") : tr("It's waiting for a block, which usually takes under a minute."))),
      gap ? null : nothingToDo(tr("You can close this page."))),
    h("div.steps.txsteps", STEP("done", tr("Signed"), from), STEP(t.state === "in_block" ? "done" : "now", tr("In a block"), inBlock || tr("Waiting")), STEP(t.state === "in_block" ? "now" : "", tr("Final"), eta ? tr`About ${eta}` : "")), kv, back];
  }
  // refused, failed, expired, replaced or dropped: what happened, and whether the
  // fee was paid. Replaced: another transfer from the wallet went through
  // with its place in line (its nonce) in a final block, so this one never
  // can.
  const paid = t.state === "failed", replacedNow = t.state === "replaced";
  const words = (t.error && t.error.words) || (t.state === "expired" ? tr("No block took it within an hour, so it expired.") : t.state === "replaced" ? tr("Another transfer from your wallet went through in its place, so this one never will.") : tr("This validator refused it."));
  // Send again starts from the same address, and from the same amount or
  // Max, whichever is less, since the failure may have left a smaller balance.
  const again = () => {
    const G = flow(S), old = units(t.amount);
    const spend = a ? units(a.spendable) : null, most = shownMost(S);
    const max = spend == null ? null : spend > most ? spend - most : 0n;
    Object.assign(G, { to: t.counterparty, amt: max == null || old <= max ? exact(old) : max > 0n ? exact(max) : "", msg: null, checked: null });
    A.go("/transactions/send");
  };
  const head = paid ? tr("The transfer failed.") : left ? (left.code === "0x0303" ? tr("This transfer expired.") : tr("This transfer was dropped.")) : tr("Nothing was sent.");
  // seen in a block that wasn't kept, and the node's send book ended it:
  // to look for it first, with no claim about its fee, and Send again
  // second, since it may have gone through after all
  if (after && !paid && !left) {
    return [h("div", { "data-answer": "" }, h("div.eyebrow1.mb12", h("span.label", tr("Send"))), h("h1.h1.mb12", tr("Your transfer hasn't shown up yet.")), h("p.lede", after.note)),
      h("div.btns.mt24.txbtns", btn(tr`Back to ${tr(BALANCE_TAB)}`, { href: "/account" }), btn(tr("Send again"), { on: again, cls: "btn-ghost" }))];
  }
  return [h("div", { "data-answer": "" }, h("div.eyebrow1.mb12", h("span.label", tr("Send"))), h("h1.h1.mb12", head), h("p.lede", words)),
    // replaced is an expected end, not a failure: another transfer the
    // holder signed went through in its place, so a calm card, and Send
    // again second, since it could pay twice
    replacedNow
      ? h("div.card.failcard", h("p.statehead", icon("info", "g you"), h("span", tr("Nothing reached "), mono(t.counterparty), ".")),
        h("p.small.m0", tr`No fee was paid, and your ${cur} didn't move.`))
      : h("div.card.bad-card.failcard", h("p.statehead.bad", icon("alert", "g"), h("span", tr("Nothing reached "), mono(t.counterparty), ".")),
        h("p.small.m0", paid ? (by
          ? [tr`It failed in block ${t.height.toLocaleString("en-US")}. Its ${t.fee != null ? `${fee(t.fee)} ` : ""}fee was paid by `, mono(by.sponsor), `${by.mode === 2 ? "" : tr("'s sponsorship")}. Nothing else moved.${a ? tr` Your balance is ${amount(a.spendable)}.` : ""}`]
          : tr`It failed in block ${t.height.toLocaleString("en-US")} and paid its ${t.fee != null ? `${fee(t.fee)} ` : ""}fee, as every transfer in a block does. Nothing else moved.${a ? tr` Your balance is ${amount(a.spendable)}.` : ""}`) : tr`No fee was paid, and your ${cur} didn't move.`)),
    replacedNow
      ? h("div.btns.mt24.txbtns", btn(tr`Back to ${tr(BALANCE_TAB)}`, { href: "/account" }), btn(tr("Send again"), { on: again, cls: "btn-ghost" }))
      : h("div.btns.mt24.txbtns", btn(tr("Send again"), { on: again }), btn(tr`Back to ${tr(BALANCE_TAB)}`, { href: "/account", cls: "btn-ghost" }))];
}
