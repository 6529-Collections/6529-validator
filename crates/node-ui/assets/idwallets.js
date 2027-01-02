import { tr } from "./language.js";
// The identity page's Wallets and money section (Sat 5 Dec 2026): the
// total across the identity's wallets, then each wallet with its balance,
// what it holds and its roles; on your own identity also which wallets
// this computer signs with, each wallet's protection (its daily limit, its
// recovery code, its recovery contacts as a count) and the actions: Send,
// Claim, Use it on this computer, Daily limit, Leave this identity, Add a
// wallet and Lost access?. Each action opens today's own screen (wallet.js,
// send.js, held.js, identity.js); this file only says where.
//
// Every figure comes from this validator's node: the identity's account
// (its wallets' parts and a leftover), each wallet's NFTs and assets on the
// 6529 chain, its rules and what waits for it. What the node doesn't carry
// yet (Memes and other Ethereum NFTs, wallet by wallet; a work's name)
// shows as coming. Nothing is read from 6529.io.
//
// Who sees what: anyone sees the wallets, their balances, what they hold
// and their Primary and This validator roles. Only you, on your own
// identity, see which wallets this computer signs with, their protection,
// what waits to be claimed and every action but Copy.

import { h, icon, btn, copyText, opsOpen, walletCap, walletStop } from "./lib.js";
import { displayHandle, units, amount } from "./chain.js";
import { inApp, discover, foundWallets } from "./grant.js";
import { num, helloName, platformOf } from "./wallet-words.js";
import { rolesOf, lockState } from "./wallet-rules.js";
import { loadMemory, waitingOf, walletOf, nameOk } from "./wallet-api.js";
import { ID_API, fullWords, MOVE_PATH, LEAVE, leaver, leftoverOf, accountPath } from "./identity.js";
import { rulesInForce, leavesOnlyByOthers, removeUnderRules } from "./rules.js";
import { EXIT_PATH, EXTRAS_OP } from "./idextras.js";
import { CLAIM_PATH } from "./held.js";
import { passkeyPlace } from "./wallet.js";
import { seatRule } from "./idvalidators.js";

export const SECTION = { id: "wallets", title: "Wallets and money" };

const HEAD = "?at=head";
const lc = (x) => String(x == null ? "" : x).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const isAddr = (a) => typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a);
export const shortAddr = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : String(a || ""));
const curOf = (ctx) => (ctx && ctx.cur) || "$fake6529";

// The most wallets an identity holds: the chain's maxWalletsPerIdentity, as
// the node gives it (lib.js walletCap), null until then. The count says it
// only at the cap, and only once the node gives it. Add a wallet stops at
// it, else at 16 with no number said (lib.js walletStop).
export const walletCapOf = (ctx) => walletCap(ctx && ctx.S);

// ---------------------------------------------------------------- the words
export const W = {
  holdOne: (name, amt, cur) => `${name}'s wallet holds ${amt} ${cur}.`,
  holdMany: (name, n, amt, cur) => `${name}'s ${n} wallets hold ${amt} ${cur}.`,
  noName: "This identity",
  leftover: (amt, cur) => `${amt} ${cur} isn't in any wallet yet.`,
  move: "Move it to a wallet",
  primary: "Primary",
  validator: "This validator's wallet",
  runs: (n) => `Runs ${n} ${n === 1 ? "validator" : "validators"}`,
  // which wallets this computer signs with (only you)
  inApp: (app) => `${app}, in this browser`,
  inBrowser: (app) => `${app}, in your browser`,
  madeHere: (pf) => (pf === "other" ? "Made on this computer" : `Made on this computer, opens with ${helloName(pf)}`),
  notHere: "Can't pay from this computer yet",
  // this validator's own wallet, which this computer runs the validator for
  validatorHere: "This validator signs for it. Paying from it isn't set up on this computer yet.",
  // nothing to send yet
  sendEmpty: "Nothing to send yet.",
  // the old Identity page's lines under the wallets (one wallet; signing rules)
  lastWallet: "An identity keeps at least one wallet, so this one can't leave.",
  rulesRemove: "Your signing rules decide who removes another wallet.",
  // the app's window, once: what a wallet's action does there
  inWindow: "In this window, a wallet's actions open in your browser.",
  yourApp: "Your wallet app",
  // what it holds (anyone)
  nfts: (pieces, works, more) => `${more ? "At least " : ""}${pieces} NFT${pieces === "1" ? "" : "s"} on the 6529 chain, from ${works} work${works === 1 ? "" : "s"}`,
  assets: (list, rest) => `${list.join(" · ")}${rest ? ` · ${rest} more` : ""}`,
  comingMemes: "Memes and other Ethereum NFTs: wallet by wallet and the full gallery",
  comingNames: "Each wallet's NFTs by name",
  // protection (only you)
  // the recovery code, named in full the first time the section says it
  code: (first) => (first ? "your recovery code (a backup code you keep on paper)" : "your recovery code"),
  limit: (app, n, cur, first) => `${app} can send up to ${n} ${cur} a day. Above that, you also need ${W.code(first)}.`,
  limitUnknown: (n, cur, first) => `This wallet can send up to ${n} ${cur} a day. Above that, you also need ${W.code(first)}.`,
  noLimit: (app, first) => `This wallet has no daily limit yet. With one, ${app} can send up to a set amount a day; above that, you also need ${W.code(first)}.`,
  noLimitHow: "This wallet has no daily limit yet. To set one, use it on this computer first.",
  setLimit: "Set a daily limit",
  codeSet: "Recovery set",
  // as Control and safety says it of a wallet with none
  noRecovery: "No recovery set",
  contacts: (n) => (n === 1 ? "1 recovery contact" : `${n} recovery contacts`),
  addContact: "Add a recovery contact",
  locked: "Locked",
  // actions (only you)
  send: "Send",
  request: "Ask for $fake6529",
  // no flow adds $fake6529 to a wallet from this page: someone sends it
  comingAdd: "Add $fake6529 to a wallet yourself, without asking someone to send it",
  home: "Open this wallet",
  claim: (amt, cur, a) => `Claim ${amt} ${cur} into ${a}`,
  claimHow: (amt, cur, a) => tr`${amt} ${cur} waits for ${a}. To claim it, use it on this computer first.`,
  use: "Use it on this computer",
  dailyLimit: "Change the daily limit",
  add: "Add a wallet",
  addApp: "A wallet app in my browser",
  comingNew: (name) => tr`Make a new wallet on this computer and add it to ${name} in one step`,
  noPhone: "A wallet on your phone can't connect here.",
  comingRemove: "Remove a wallet",
  chooseSeat: "Choose which wallet stands for your identity",
  changeSeat: "Change which wallet stands for your identity",
  // Leave this identity already takes this computer's own wallet out
  comingRemoveOther: "Remove another wallet from your identity",
  lost: "Recover a wallet",
  lostFind: "I made a wallet on this computer before",
  lostFindWhy: (pf) => (pf === "other" ? "finds it on this computer" : tr`finds it with ${helloName(pf)}`),
  lostBroken: "My computer is lost or broken",
  lostBrokenWhy: "use your recovery code",
  lostHelp: "Someone asked me to help them back in",
  copy: "Copy the address",
  copied: "Copied.",
  noCopy: "Couldn't copy here.",
  onChain: (a) => `${a} on Chain`,
  // Use it on this computer (only you)
  useHead: (a) => `Use ${a} on this computer`,
  useAsk: "Which wallet app has it?",
  useNone: "A wallet on your phone can't connect to this page. Use a wallet app in your browser.",
  useNotHere: "Not in any wallet app here?",
  useOk: (app) => tr`${app} has it. This computer can use it now.`,
  useOther: (app, got, want) => `${app} is on ${got}, which isn't this wallet. Switch ${app} to ${want}.`,
  useNo: (app) => `${app} didn't connect. Nothing changed.`,
  close: "Close",
  readFailed: "This validator didn't answer for this part. It asks again in a few seconds.",
  reading: "Reading the wallets…",
};

// ---------------------------------------------------------------- answers
const isFailed = (x) => !!(x && typeof x === "object" && !Array.isArray(x) && typeof x.error === "string" && "status" in x);
const notThere = (x) => isFailed(x) && x.status === 404;
const dataOf = (x) => (x && typeof x === "object" && !Array.isArray(x) && "data" in x && "read" in x ? x.data : x);
const digits = (v) => /^\d{1,78}$/.test(String(v));

// The identity's account: { total, wallets: Map(address -> units), left },
// each part in base units; null when the node gave none.
export function partsOf(acct) {
  const a = dataOf(acct);
  const hd = a && typeof a === "object" && a.holdings && typeof a.holdings === "object" ? a.holdings : null;
  if (!hd) return null;
  const wallets = new Map();
  for (const x of Array.isArray(hd.wallets) ? hd.wallets : []) if (x && isAddr(x.address) && digits(x.amount)) wallets.set(lc(x.address), BigInt(String(x.amount)));
  const left = leftoverOf(a);
  return { total: digits(hd.total) ? BigInt(String(hd.total)) : null, wallets, left: left === null ? 0n : BigInt(left) };
}

// What one wallet holds on the 6529 chain: { pieces, works, more } of its
// NFTs (GET holdings/by-wallet), null when unread.
export function nftsOf(ans) {
  const d = dataOf(ans);
  if (!d || typeof d !== "object" || !Array.isArray(d.holdings)) return null;
  let pieces = 0n;
  const works = new Set();
  for (const x of d.holdings) {
    if (!x || !digits(x.quantity) || BigInt(String(x.quantity)) === 0n) continue;
    pieces += BigInt(String(x.quantity));
    works.add(lc(x.workId));
  }
  return { pieces, works: works.size, more: !!d.more };
}
// Its assets other than the chain's currency, each "{amount} {symbol}"
// (GET assets/by-wallet): { shown (the first three), rest }, null when
// unread.
export function assetsOf(ans) {
  const d = dataOf(ans);
  const rows = Array.isArray(d) ? d : d && Array.isArray(d.rows) ? d.rows : d && Array.isArray(d.data) ? d.data : null;
  if (!rows) return null;
  const list = rows.filter((r) => r && Number(r.kind) !== 1 && digits(r.amount) && BigInt(String(r.amount)) > 0n && typeof r.symbol === "string" && r.symbol)
    .map((r) => `${assetShown(String(r.amount), Number(r.decimals) || 0)} ${r.symbol}`);
  return { shown: list.slice(0, 3), rest: Math.max(0, list.length - 3) };
}
// An asset's amount in its own decimals, without trailing zeros, grouped.
// The rows' amount the way the page shows money: two decimals where the
// asset has them (1,500.00 GLOW), whole where it has none (40 SEED).
export function assetShown(raw, dec) {
  const d = Math.max(0, Math.min(36, dec | 0));
  if (d === 0) return assetAmount(raw, 0);
  const v = BigInt(raw), p = 10n ** BigInt(d);
  const cents = d >= 2 ? (v % p) / 10n ** BigInt(d - 2) : (v % p) * 10n ** BigInt(2 - d);
  return `${(v / p).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",")}.${cents.toString().padStart(2, "0")}`;
}
export function assetAmount(raw, dec) {
  const v = BigInt(raw);
  const d = Math.max(0, Math.min(36, dec | 0));
  const p = 10n ** BigInt(d);
  const whole = (v / p).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const frac = d ? (v % p).toString().padStart(d, "0").replace(/0+$/, "") : "";
  return frac ? `${whole}.${frac}` : whole;
}

// A wallet's protection from its rules read (GET wallets/{a}): { limit,
// code, contacts, locked }, { none: true } for a wallet with no rules, null
// when unread or failed.
export function guardOf(ans, now) {
  if (notThere(ans)) return { none: true };
  const d = dataOf(ans);
  if (!d || typeof d !== "object" || isFailed(d)) return null;
  const pol = d.policy;
  if (!pol) return { none: true };
  try {
    const r = rolesOf(pol);
    const rec = d.pending && d.pending.kind === "recovery" ? d.pending : null;
    return {
      limit: digits(pol.dailyLimit) ? BigInt(String(pol.dailyLimit)) : null,
      code: r.backup.length > 0,
      contacts: r.helper.length,
      locked: !!lockState(d.lock, rec, now).locked,
    };
  } catch (_) {
    return null;
  }
}

// ---------------------------------------------------------------- this computer's wallets
// The wallets a wallet app connected in this tab, by the accounts it gave
// when asked to connect (Use it on this computer): address -> the app's
// name. The page asks wallet apps nothing else; which app has a wallet
// otherwise comes from the name this computer saved with it.
const CONNECTED = new Map();
// Use it on this computer's open panels, by wallet: { open, msg }.
const PICK = new Map();
export const resetApps = () => { CONNECTED.clear(); PICK.clear(); };
// The wallet apps' announcements (EIP-6963), so Use it on this computer
// lists them by name; an announcement asks a wallet app for nothing.
export function appsHaving(rerender) {
  if (typeof window !== "undefined") { try { discover(() => { if (rerender) rerender(); }); } catch (_) { /* no wallet apps here */ } }
  return CONNECTED;
}

// A wallet app by the name it gives the browser; "Your wallet app" when it
// gives none (grant.js foundWallets names a bare window.ethereum "Browser
// wallet").
const appNameOf = (w) => (w && w.info && w.info.name && w.info.uuid !== "window.ethereum" ? w.info.name : W.yourApp);

// How this computer signs for `a`: { kind: "app", app } for a wallet app in
// this browser (or one this computer set a daily limit for), { kind: "made" }
// for a wallet made here, else null.
export function hereOf(a, mem, apps) {
  const rec = walletOf(mem, a);
  const signers = (rec && rec.signers) || [];
  if (apps && apps.has(lc(a))) return { kind: "app", app: apps.get(lc(a)), here: true };
  if (signers.some((x) => x && x.keyType === 6)) return { kind: "made" };
  const k = signers.find((x) => x && x.keyType === 1);
  if (k) return { kind: "app", app: k.label && k.label !== "MetaMask" && nameOk(k.label) ? k.label : null, here: false };
  return null;
}

// ---------------------------------------------------------------- the reads
// The view belongs to this page and principal. It carries no authority.
const championViews = new WeakMap();
const principal = (p) => typeof p === "string" && /^0x[0-9a-f]{64}$/i.test(p) && !/^0x0+$/i.test(p);
const oneWallet = (id) => Array.isArray(id?.wallets) && id.wallets.length === 1 && isAddr(id.wallets[0]);
const capUnits = (v) => typeof v === "string" && /^(0|[1-9][0-9]{0,38})$/.test(v) && BigInt(v) < (1n << 128n);
const exactMoney = (v) => amount(v, { dp: 18 }).replace(/0+$/, "").replace(/\.$/, "");

function championView(ctx) {
  const p = lc(ctx.principalId);
  const saved = championViews.get(ctx.S);
  return saved?.p === p ? saved : { p, at: "head", after: null };
}

function championReads(ctx, out) {
  const { p, at, after } = championView(ctx);
  if (!principal(p) || !same(p, ctx.identity?.principalId)) return;
  if (ctx.identity.champion !== true && ctx.identity.championFounder !== true) return;
  out.push({ key: "championTip", url: `${ID_API}/status`, every: 15000 });
  out.push({ key: "championIdentity", url: `${ID_API}/identities/${p}?at=${at}`, every: 15000 });
  if (ctx.identity.champion === true) {
    out.push({ key: "championLevel", url: `${ID_API}/level/${p}?at=${at}`, every: 15000 });
  }
  if (ctx.identity.championFounder === true) {
    const page = after === null ? "" : `&after=${after}`;
    out.push({ key: `championList:${p}:${at}:${after ?? "first"}`, url: `${ID_API}/champions?founder=${p}&limit=10&at=${at}${page}`, every: 15000 });
  }
}

function championStatus(level, p) {
  const s = level?.champion;
  if (!same(level?.principalId, p) || !s || typeof s.paused !== "boolean" || typeof s.frozen !== "boolean" ||
      !capUnits(s.dailyOutCap) || !capUnits(s.capLeftToday) || BigInt(s.capLeftToday) > BigInt(s.dailyOutCap)) return null;
  return s;
}

// A status, the identity and the requested record must describe the same
// state. Height alone cannot tell a replaced block from the one it replaced.
function sameChampionView(ctx, data, answer) {
  const { p, at } = championView(ctx);
  const tip = data.championTip?.data;
  const current = tip?.[at];
  const id = data.championIdentity?.data;
  const matches = (a) => !isFailed(a) && a?.read?.at === at && a.read.height === current.height &&
    a.read.time === current.time && same(a.read.root, current.root) && same(a.read.network, current.network);
  return !isFailed(data.championTip) && tip?.ready === true && current?.at === at && principal(current.root) &&
    principal(current.network) && Number.isSafeInteger(current.height) && current.height >= 0 &&
    Number.isSafeInteger(current.time) && current.time >= 0 && matches(answer) && matches(data.championIdentity) &&
    same(id?.principalId, p) && (ctx.identity.championFounder !== true || id.championFounder === true) &&
    (ctx.identity.champion !== true || (id.champion === true && oneWallet(id) && oneWallet(ctx.identity) &&
      same(id.wallets[0], ctx.identity.wallets[0])));
}

function championPanel(ctx, data) {
  const id = ctx.identity;
  if (id?.champion !== true && id?.championFounder !== true) return null;
  const { p, at, after } = championView(ctx);
  const cur = curOf(ctx);
  const problem = (wait) => h("p.small.m0", { role: "status" }, wait ? tr("Reading Champion records...") : tr("Champion records unavailable. Check again before sending."));
  if (!principal(p) || !same(p, id.principalId)) return problem(false);
  const move = (label, target, cursor = null) => btn(label, { cls: "btn-ghost btn-sm", on: () => {
    championViews.set(ctx.S, { p, at: target, after: cursor });
    ctx.rerender();
  } });
  const valid = (a) => sameChampionView(ctx, data, a);
  const block = (a) => h("p.cap.m0", tr`${at === "head" ? "Latest" : "Finalized"} block ${a.read.height}`);
  const status = (s) => !s ? problem(false) : h("div",
    h("p.small.m0", [s.paused && tr("Paused"), s.frozen && tr("Frozen"), !s.paused && !s.frozen && tr("Neither paused nor frozen")].filter(Boolean).join(" · ")),
    h("p.small.m0", tr`${exactMoney(s.capLeftToday)} of ${exactMoney(s.dailyOutCap)} ${cur} left under the daily limit, fees included. The day starts at midnight UTC.`));
  const children = [];
  if (id.champion === true) {
    const a = data.championLevel;
    children.push(h("h3.m0", tr("Champion wallet")));
    if (oneWallet(id)) {
      const w = lc(id.wallets[0]);
      children.push(h("a.mono", { href: accountPath(w), "data-nav": "" }, w),
        h("p.small.m0", tr("Only this wallet can record a knowledge store for this Champion. The record identifies the contents. It does not install a key.")));
      if (valid(a)) children.push(block(a), status(championStatus(a.data, p)));
      else children.push(problem(a === undefined));
    } else children.push(problem(false));
  }
  if (id.championFounder === true) {
    const a = data[`championList:${p}:${at}:${after ?? "first"}`];
    children.push(h("h3.m0", tr("Champions founded by this identity")),
      h("p.small.m0", tr("A wallet linked to the founder signs to create a Champion with its consent, change its charter or daily limit, pause it or resume it. A grant cannot authorize these changes.")));
    if (valid(a) && Array.isArray(a.data)) {
      children.push(block(a));
      for (const row of a.data) {
        const target = row?.champion, who = row?.identity;
        if (!Number.isSafeInteger(row?.index) || row.index < 0 || row.index > 4294967295 ||
            (after !== null && row.index <= Number(after)) || !principal(target) || !same(p, row.founder) || !same(target, who?.principalId) ||
            who.champion !== true || !oneWallet(who) || !principal(row.charterHash) ||
            !capUnits(row.dailyOutCap) || typeof row.paused !== "boolean") {
          children.push(problem(false));
          continue;
        }
        const s = championStatus(row.level, target);
        const w = lc(who.wallets[0]);
        children.push(h("div.idw-row",
          h("a", { href: `/identity/${lc(target)}`, "data-nav": "" }, displayHandle(who.handle) || target),
          h("p.small.m0", tr("Wallet "), h("a.mono", { href: accountPath(w), "data-nav": "" }, w)),
          h("p.cap.m0", tr`Charter fingerprint ${row.charterHash}`),
          s && s.paused === row.paused && s.dailyOutCap === row.dailyOutCap ? status(s)
            : h("p.small.m0", `${row.paused ? "Paused" : tr("Pause off")}. Daily limit ${exactMoney(row.dailyOutCap)} ${cur}. Freeze and remaining limit unavailable.`)));
      }
      if (!a.data.length) children.push(h("p.small.m0", tr("No Champions on this page.")));
      if (a.next != null) {
        const next = a.next;
        const ok = typeof next === "string" && /^(0|[1-9]\d{0,9})$/.test(next) && Number(next) <= 4294967295 && (after === null || Number(next) > Number(after));
        children.push(ok ? move("Next page", at, next) : problem(false));
      }
    } else children.push(problem(a === undefined));
    if (after !== null) children.push(move("First page", at));
  }
  return h("section.idw-guard.idw-champions", { "aria-label": tr("Champion records") }, children,
    h("p.cap.m0", tr("Limits are not balances. Latest blocks can change. A pending request is not a confirmed change. Send opens a separate review. These records do not authorize a payment. This page cannot sign Champion changes, release keys or send key lists.")),
    move(at === "head" ? "Show finalized records" : "Show latest records", at === "head" ? "finalized" : "head"));
}

// A finalized view is for comparison only. Never use it to offer a send.
function championSendBlocked(ctx, data) {
  const id = ctx.identity;
  if (id.champion !== true) return false;
  const a = data.championLevel;
  const s = championStatus(a?.data, ctx.principalId);
  // ChainAccount has no root. It supplies a balance, never authorization.
  // Refuse even the navigation shortcut on any observable mismatch.
  const account = data.account;
  const holdings = account?.holdings?.wallets;
  return championView(ctx).at !== "head" || !sameChampionView(ctx, data, a) ||
    !same(account?.account, id.principalId) || account.as_of?.height !== a.read.height ||
    account.as_of.time !== a.read.time || !Array.isArray(holdings) || holdings.length !== 1 ||
    !same(holdings[0]?.address, id.wallets[0]) || !capUnits(holdings[0].amount) || BigInt(holdings[0].amount) === 0n ||
    !s || s.paused || s.frozen || BigInt(s.capLeftToday) === 0n;
}

export function reads(ctx, data = {}) {
  const ws = (ctx.identity && ctx.identity.wallets) || [];
  const out = [{ key: "account", url: `/api/v1/chain/account/${lc(ctx.principalId)}`, every: 15000 }];
  championReads(ctx, out);
  const parts = data.account ? partsOf(data.account) : null;
  for (const w0 of ws) {
    const w = lc(w0);
    out.push({ key: `nfts:${w}`, url: `${ID_API}/holdings/by-wallet/${w}${HEAD}&limit=1000`, every: 60000 });
    out.push({ key: `assets:${w}`, url: `${ID_API}/assets/by-wallet/${w}${HEAD}&limit=100`, every: 60000 });
    if (data.account !== undefined && !(parts && parts.wallets.has(w))) out.push({ key: `bal:${w}`, url: `/api/v1/chain/account/${w}`, every: 15000 });
    if (ctx.mine) {
      out.push({ key: `rules:${w}`, url: `${ID_API}/wallets/${w}${HEAD}`, every: 15000 });
      out.push({ key: `held:${w}`, url: `${ID_API}/held/${w}${HEAD}`, every: 15000 });
    }
  }
  return out;
}

// ---------------------------------------------------------------- the actions
// Leave this identity, as Identity's own row did (identity.js removeWallet):
// a wallet only the waiting rules name is removed by them (rules.js); else
// the leave form for the wallet that signs here, the identity extras' when
// the chain runs them. Opened from /identity, which the form checks.
export function leaveWallet(S, A, w) {
  if (leavesOnlyByOthers(S, w)) return removeUnderRules(S, A, w);
  const F = S.idf || (S.idf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {} });
  Object.assign(F, { target: lc(w), msg: null, phase: "idle", draft: null });
  if (S.path !== "/identity") A.go("/identity");
  return A.go(opsOpen(S, EXTRAS_OP) ? EXIT_PATH : "/identity/wallets/remove");
}
// Add a wallet: today's screen, or the signing rules' when they decide.
export const addHref = (S) => (S && rulesInForce(S) ? "/identity/rules/add" : "/identity/wallets/add");

// The app's window (its session says so, grant.js inApp): no wallet apps.
const appWindow = (ctx) => !!ctx.app || !!(ctx.session && ctx.session.app) || (ctx.S ? inApp(ctx.S) : false);

// Use it on this computer: the wallet apps by name; the one chosen is asked
// for its accounts, and it has the wallet when that account is this one.
async function useWith(ctx, a, w) {
  const name = appNameOf(w);
  const P = PICK.get(lc(a)) || {};
  try {
    const acc = await w.provider.request({ method: "eth_requestAccounts" });
    const got = Array.isArray(acc) ? acc.map(lc) : [];
    if (!got.length) {
      PICK.set(lc(a), { ...P, open: true, msg: [true, W.useNo(name)] });
    } else if (got.includes(lc(a))) {
      PICK.set(lc(a), { ...P, open: true, msg: [false, W.useOk(name)] });
      for (const x of got) if (isAddr(x) && !CONNECTED.has(x)) CONNECTED.set(x, name);
    } else {
      PICK.set(lc(a), { ...P, open: true, msg: [true, W.useOther(name, shortAddr(got[0] || ""), shortAddr(a))] });
    }
  } catch (_) {
    PICK.set(lc(a), { ...P, open: true, msg: [true, W.useNo(name)] });
  }
  ctx.rerender();
}
function usePanel(ctx, a) {
  const P = PICK.get(lc(a));
  const lostLink = h("a", { href: "#idw-lost", onclick: () => { const d = typeof document !== "undefined" && document.getElementById ? document.getElementById("idw-lost") : null; if (d) d.open = true; } }, W.lost);
  // the app's window has no wallet apps: the step opens in the browser
  if (appWindow(ctx)) {
    const card = ctx.S && ctx.A ? passkeyPlace(ctx.S, ctx.A, "/wallet", "app") : null;
    return h("div.idw-use", { role: "group", "aria-label": W.useHead(shortAddr(a)) }, h("p.small.m0", h("b", W.useHead(shortAddr(a)))), card);
  }
  const apps = (() => { try { return foundWallets(); } catch (_) { return []; } })();
  return h("div.idw-use", { role: "group", "aria-label": W.useHead(shortAddr(a)) },
    h("p.small.m0", h("b", W.useHead(shortAddr(a)))),
    apps.length
      ? [h("p.small.mt8", W.useAsk), h("div.btns.mt8", apps.map((w) => btn(appNameOf(w), { cls: "btn-ghost btn-sm", on: () => useWith(ctx, a, w) })))]
      : h("p.small.mt8", W.useNone),
    P && P.msg ? h(`p.small.mt8${P.msg[0] ? ".bad" : ""}`, { role: P.msg[0] ? "alert" : "status" }, P.msg[1]) : null,
    h("p.cap.mt8", `${W.useNotHere} `, lostLink),
    h("div.btns.mt8", btn(W.close, { cls: "btn-quiet btn-sm", on: () => { PICK.delete(lc(a)); ctx.rerender(); } })));
}

// ---------------------------------------------------------------- the section
export function render(ctx, data = {}) {
  const id = ctx.identity || {};
  const ws = (id.wallets || []).map(lc);
  const cur = curOf(ctx);
  const own = !!ctx.mine && ctx.can !== false;
  const pf = platformOf();
  const now = Number(ctx.now) || Date.now();
  const acct = data.account;
  const parts = acct && !isFailed(acct) ? partsOf(acct) : null;

  // each wallet's balance: its part of the identity's, else its own account
  const balOf = (w) => {
    if (parts && parts.wallets.has(w)) return parts.wallets.get(w);
    const b = dataOf(data[`bal:${w}`]);
    if (notThere(data[`bal:${w}`])) return 0n;
    return b && typeof b === "object" && digits(b.available) ? BigInt(String(b.available)) : null;
  };
  const bals = ws.map(balOf);
  // the identity's figure is the sum of its wallets; a leftover has its own line
  const total = bals.every((b) => b !== null) ? bals.reduce((s, b) => s + b, 0n) : null;
  // money with two decimals everywhere (3,200.00, 0.00), a daily limit too
  const money = (u) => amount(BigInt(u).toString());
  const limitText = (u) => money(u);
  // the recovery code is named in full the first time the section says it
  let firstCode = true;
  const codeOnce = () => { const f = firstCode; firstCode = false; return f; };

  // the head: the total across the wallets, and how many of the most it holds
  const name = displayHandle(id.handle) || W.noName;
  const headLine = total === null
    ? (acct === undefined ? h("p.small.dim.m0", W.reading) : isFailed(acct) ? h("p.small.dim.m0", W.readFailed) : h("p.small.dim.m0", W.reading))
    : h("p.idw-total.m0", ws.length === 1 ? W.holdOne(name, money(total), cur) : W.holdMany(name, ws.length, money(total), cur));
  const cap = walletCapOf(ctx), full = ws.length >= walletStop(ctx && ctx.S);
  const capLine = full ? h("p.cap.m0", fullWords(cap, ws.length)) : null;
  const winLine = own && appWindow(ctx) ? h("p.cap.idw-window.mt8", W.inWindow) : null;
  const left = parts && parts.left > 0n ? parts.left : 0n;
  const leftLine = left > 0n ? h("p.small.idw-left.mt8", W.leftover(money(left), cur), own ? [" ", h("a", { href: MOVE_PATH, "data-nav": "" }, W.move)] : null) : null;

  // only you: this computer's wallets and the browser's wallet apps
  const mem = own ? loadMemory({ session: ctx.session }) : { wallets: [] };
  const apps = own && !appWindow(ctx) ? appsHaving(ctx.rerender) : new Map();
  const out = own && ctx.S ? leaver(ctx.S, id) : null;
  const helps = own && Array.isArray(mem.helps) && mem.helps.length > 0;
  const current = (mem.wallets || [])[0] || null;

  // the primary first, then the order the chain lists them in
  const order = [...ws].sort((a, b) => (same(a, id.primary) ? -1 : same(b, id.primary) ? 1 : 0));
  const rows = order.map((w) => {
    const prim = same(w, id.primary), val = same(w, ctx.me);
    const here = own ? hereOf(w, mem, apps) : null;
    // another identity's wallet that runs its validators, as 6529.io marks it
    const runsN = !own && ctx.runs && ctx.runs.byWallet instanceof Map ? Number(ctx.runs.byWallet.get(String(w).toLowerCase())) || 0 : 0;
    const tags = [prim ? h("span.tag", W.primary) : null, val ? h("span.tag.you", W.validator) : null, runsN > 0 ? h("span.tag.idw-runs", W.runs(runsN)) : null].filter(Boolean);
    const b = balOf(w);
    const copy = h("button.idcopy", { type: "button", "aria-label": `${W.copy}: ${w}`, title: W.copy, onclick: () => copyText(w).then((ok) => (ctx.A && ctx.A.flash ? ctx.A.flash(ok ? W.copied : W.noCopy, !ok) : null)) }, icon("copy", ""));
    const top = h("div.idw-top",
      h("span.idw-addr", h("a.mono", { href: accountPath(w), "data-nav": "", title: W.onChain(shortAddr(w)), "aria-label": W.onChain(shortAddr(w)) }, shortAddr(w)), copy),
      tags.length ? h("span.idw-tags", tags) : null,
      h("span.idw-bal", b === null ? "…" : `${money(b)} ${cur}`));

    // what it holds on the 6529 chain
    const nf = nftsOf(data[`nfts:${w}`]);
    const as = assetsOf(data[`assets:${w}`]);
    const holds = [];
    if (nf && nf.pieces > 0n) holds.push(W.nfts(nf.pieces.toString(), nf.works, nf.more));
    if (as && as.shown.length) holds.push(W.assets(as.shown, as.rest));
    const holdLine = holds.length ? h("p.small.idw-holds.m0", holds.join(". ") + ".")
      // nothing on the 6529 chain: no line (its Memes on Ethereum are coming, so "none" could mislead)
      : isFailed(data[`nfts:${w}`]) || isFailed(data[`assets:${w}`]) ? h("p.small.dim.idw-holds.m0", W.readFailed) : null;

    // only you: on this computer, its protection, what waits, the actions
    let mineKids = [];
    if (own) {
      // in the app's window no wallet app is here: never "in this browser"
      const hereWords = !here ? (same(w, ctx.me) ? W.validatorHere : W.notHere) : here.kind === "made" ? W.madeHere(pf) : here.here && !appWindow(ctx) ? W.inApp(here.app || W.yourApp) : W.inBrowser(here.app || W.yourApp);
      const g = guardOf(data[`rules:${w}`], now);
      const app = here ? (here.kind === "made" ? "This computer" : here.app || W.yourApp) : null;
      const isCurrent = !!(current && same(current.address, w));
      // what the guard line says: a daily limit, or how to set one; the
      // recovery code and contacts only where they are set, or where this
      // computer offers adding one
      const recovery = g && !g.none ? [g.code ? W.codeSet : W.noRecovery, g.contacts > 0 ? W.contacts(g.contacts) : null, g.locked ? W.locked : null].filter(Boolean) : [];
      const guard = g === null ? null : g.none
        ? (here && here.kind === "made" ? null : h("div.idw-guard", h("p.small.m0", here && here.kind === "app" ? W.noLimit(app, codeOnce()) : W.noLimitHow), h("p.cap.m0", W.noRecovery)))
        : h("div.idw-guard",
          g.limit !== null ? h("p.small.m0", here ? W.limit(app, limitText(g.limit), cur, codeOnce()) : W.limitUnknown(limitText(g.limit), cur, codeOnce())) : null,
          recovery.length || (g.contacts === 0 && isCurrent) ? h("p.cap.m0", recovery.join(" · "),
            g.contacts === 0 && isCurrent ? [recovery.length ? " · " : "", h("a", { href: "/wallet/contact", "data-nav": "" }, W.addContact)] : null) : null);
      const wt = waitingOf(dataOf(data[`held:${w}`]), w);
      const waiting = wt && wt.items.length ? wt.items.reduce((s, x) => s + BigInt(x.amount), 0n) : 0n;
      const acts = [];
      // Send from a wallet this computer signs with: a wallet app's on Send,
      // a wallet made here on its own Pay page
      const empty = b === 0n || championSendBlocked(ctx, data);
      if (here && here.kind === "app" && !empty) acts.push(btn(W.send, { href: `/transactions/send?from=${w}`, cls: "btn-ghost btn-sm" }));
      // a wallet made here: Send and Request on its own pages
      else if (here && here.kind === "made" && isCurrent) acts.push(...(empty ? [] : [btn(W.send, { href: "/wallet/pay", cls: "btn-ghost btn-sm" })]), btn(W.request, { href: "/wallet/request", cls: "btn-ghost btn-sm" }));
      // what waits, into this wallet: a wallet app's on Claim, a wallet made
      // here on its own page (wallet.js takes it in there); a wallet this
      // computer can't use yet says what comes first
      let claimLine = null;
      if (waiting > 0n && here && here.kind === "app") acts.push(btn(W.claim(money(waiting), cur, shortAddr(w)), { href: CLAIM_PATH, cls: "btn-ghost btn-sm" }));
      else if (waiting > 0n && here && here.kind === "made" && isCurrent) acts.push(btn(W.claim(money(waiting), cur, shortAddr(w)), { href: `/wallet/home?wallet=${w}`, cls: "btn-ghost btn-sm" }));
      else if (waiting > 0n) claimLine = h("p.small.idw-claim.m0", W.claimHow(money(waiting), cur, shortAddr(w)));
      if (!here) acts.push(btn(W.use, { cls: "btn-ghost btn-sm", on: () => { PICK.set(w, { open: true }); ctx.rerender(); } }));
      // the daily limit: set one on a wallet app's wallet without rules; change
      // it on the wallet whose rules this computer keeps
      if (g && g.none && here && here.kind === "app") acts.push(btn(W.setLimit, { href: `/wallet/protect?wallet=${w}`, cls: "btn-ghost btn-sm" }));
      else if (g && !g.none && isCurrent) acts.push(btn(W.dailyLimit, { href: "/wallet/limit", cls: "btn-ghost btn-sm" }));
      // and its own page (/wallet/home, the page /wallet opened before), last
      // every wallet this computer remembers, made here or a wallet app's: its own page
      if (walletOf(mem, w)) acts.push(h("a.idw-home", { href: `/wallet/home?wallet=${w}`, "data-nav": "" }, W.home));
      if (ws.length > 1 && same(w, out) && ctx.S && ctx.A) acts.push(h("button.linkbtn.idw-leave", { type: "button", "aria-label": `${LEAVE}: ${shortAddr(w)}`, onclick: () => leaveWallet(ctx.S, ctx.A, w) }, LEAVE));
      const P = PICK.get(w);
      mineKids = [h("p.cap.idw-here.m0", hereWords), guard, claimLine, acts.length ? h("div.btns.idw-acts", acts) : null, P && P.open ? usePanel(ctx, w) : null];
    }
    return h(`li.idw-row${prim ? ".prim" : ""}`, { "data-wallet": w }, top, holdLine, ...mineKids);
  });

  // only you: Add a wallet and Lost access?
  const foot = own ? h("div.idw-foot",
    !full && id.champion !== true ? h("details.idw-add", h("summary.btn.btn-ghost.btn-sm", icon("plus", ""), h("span", W.add)),
      h("div.idw-choices", btn(W.addApp, { href: addHref(ctx.S), cls: "btn-ghost btn-sm" }), h("p.cap.m0", W.noPhone), coming(W.comingNew(displayHandle(id.handle) || W.noName.toLowerCase())))) : null,
    id.champion === true ? h("p.cap.m0", tr("A Champion keeps a single wallet.")) : coming(W.comingAdd),
    ws.length < 2 ? h("p.cap.m0", W.lastWallet)
      : ctx.S && rulesInForce(ctx.S) ? h("p.cap.m0", `${W.rulesRemove} `, h("a", { href: "/identity/rules/remove", "data-nav": "" }, W.comingRemove))
        : coming(W.comingRemoveOther),
    h("details.idw-lost#idw-lost", h("summary.linkbtn", W.lost),
      h("ul.idw-choices",
        h("li", h("a", { href: "/wallet/new#find", "data-nav": "" }, W.lostFind), h("span.cap", ` ${W.lostFindWhy(pf)}`)),
        h("li", h("a", { href: "/wallet/lost", "data-nav": "" }, W.lostBroken), h("span.cap", ` ${W.lostBrokenWhy}`)),
        helps ? h("li", h("a", { href: "/wallet/help", "data-nav": "" }, W.lostHelp)) : null))) : null;

  return h("div.card.idp-card.idw",
    h("div.idw-head", headLine),
    capLine, leftLine, winLine,
    championPanel(ctx, data),
    h("ul.idw-list", { "aria-label": tr("Wallets") }, rows),
    coming(W.comingMemes), coming(W.comingNames),
    // the wallet that stands for your identity, chosen with signing rules (rule
    // version 12, in force or scheduled); the page that signs it isn't built yet
    own && seatRule(ctx.chain) ? coming(id.validatorSeat && id.validatorSeat.account ? W.changeSeat : W.chooseSeat) : null,
    foot);
}

// An item the chain doesn't carry yet (the page's shared row).
function coming(label) {
  return h("div.idp-coming", h("span", label), h("span.idp-tag", tr("Coming")));
}
