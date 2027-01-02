import { tr } from "./language.js";
// The identity page's second section, anything that needs you: only on
// this validator's own identity, and only when something does. Each item is
// one line and the one place to act on it:
// - $fake6529 waiting for one of its wallets to claim (GET id/held);
// - a recovery of one of its wallets under way (GET id/wallets, its
//   pending recovery);
// - a setup that didn't finish: a wallet being added that waits for its
//   own signature, a merge that waits for signatures or has steps still to
//   run, a 6529 wallet whose setting up didn't go through;
// - a payment of a shared wallet it is a member of, waiting for its
//   approval (GET id/policy/by-member, then the shared wallet's proposals,
//   then each open one).
// A vote and a new device to approve have no record on the chain yet:
// they show here once they do, and never as an empty promise.

import { whenHere, dayDate } from "./lib.js";
import { takeBackOf, HANDLE_BACK_PATH } from "./idextras.js";
import { displayHandle, amount } from "./chain.js";
import { ID_API, heldJoin, heldMergeOf, mergesOpen, MERGE_PATH, MERGE_STEP_PATH } from "./identity.js";
import { loadMemory, waitingOf, holdsPasskey, ownMemory } from "./wallet-api.js";
import { pendingDone, pendChainOf } from "./wallet.js";
import { when, ownRecovery } from "./wallet-words.js";
import { pastItsDate } from "./wallet-rules.js";
import { CLAIM_PATH } from "./held.js";
import { dataOf, isFailed, lc, same, shortAddr } from "./idpage.js";
import { dateWords } from "./idwho.js";

export const SECTION = { id: "needs", title: "Anything that needs you" };

// The most open proposals this page asks about at once.
const MOST_PROPOSALS = 8;
// The most wallets it asks about, a bound on its reads, never said on the
// page: the highest maxWalletsPerIdentity a rule set can set (4 to 16), so
// no identity has more.
const MOST_WALLETS = 16;
const ok = (a) => a !== undefined && !isFailed(a);

// The accounts a wallet is a member of, as GET /v1/policy/by-member/{a}
// answers: an object { wallet, proven, boundTo, accounts: [...] }; none
// while it reads, failed, or answers another shape.
export function memberAccounts(x) {
  const d = ok(x) ? dataOf(x) : null;
  return d && typeof d === "object" && Array.isArray(d.accounts) ? d.accounts : [];
}

// ---------------------------------------------------------------- reads
export function reads(ctx, data) {
  if (!ctx.mine) return [];
  const out = [];
  const ws = (ctx.identity.wallets || []).slice(0, MOST_WALLETS).map(lc);
  for (const w of ws) {
    out.push({ key: `held:${w}`, url: `${ID_API}/held/${w}?at=head`, every: 15_000 });
    out.push({ key: `wl:${w}`, url: `${ID_API}/wallets/${w}?at=head`, every: 30_000 });
    out.push({ key: `mem:${w}`, url: `${ID_API}/policy/by-member/${w}?at=head`, every: 60_000 });
  }
  // the shared wallets its wallets are members of, then their open proposals
  const shared = new Set();
  for (const w of ws) {
    for (const r of memberAccounts(data[`mem:${w}`])) if (r && r.kind === "shared" && r.member === true && /^0x[0-9a-f]{64}$/.test(lc(r.account))) shared.add(lc(r.account));
  }
  const open = [];
  for (const a of shared) {
    out.push({ key: `props:${a}`, url: `${ID_API}/shared/${a}/proposals?at=head`, every: 60_000 });
    const list = ok(data[`props:${a}`]) ? dataOf(data[`props:${a}`]) : null;
    for (const p of Array.isArray(list) ? list : []) if (p && p.takesApprovals && /^0x[0-9a-f]{64}$/.test(lc(p.proposalId))) open.push(lc(p.proposalId));
  }
  for (const id of open.slice(0, MOST_PROPOSALS)) out.push({ key: `prop:${id}`, url: `${ID_API}/proposal/${id}?at=head`, every: 60_000 });
  return out;
}

// ---------------------------------------------------------------- the items
// [{ key, words, action: { label, href } | null }], in the order they show.
export function needsOf(ctx, data) {
  if (!ctx.mine) return [];
  const id = ctx.identity, S = ctx.S || {};
  const ws = (id.wallets || []).slice(0, MOST_WALLETS).map(lc);
  const cur = ctx.cur || "$fake6529";
  const out = [];
  // a handle given up that only this identity can take back, for a while
  const tb = takeBackOf(id, ctx.now);
  if (tb) out.push({ key: "handle-back", words: tr`${displayHandle(tb.handle)} is no longer your handle. Only your identity can take it back, until ${whenHere(Math.floor(tb.until / 1000))}.`, short: tr`Take back your old handle ${displayHandle(tb.handle)} by ${dayDate(Math.floor(tb.until / 86400000))}`, action: ctx.can ? { label: tr("Take it back"), href: HANDLE_BACK_PATH } : null });
  // $fake6529 waiting to claim, wallet by wallet, as each wallet's card says
  // it: a wallet this computer signs with claims it here; another is used on
  // this computer first (its card below has Use it on this computer)
  const mem = safeMemory(S);
  for (const w of ws) {
    const a = data[`held:${w}`];
    const got = ok(a) ? waitingOf(dataOf(a), w) : null;
    const sum = (got ? got.items : []).reduce((s, x) => s + BigInt(x.amount), 0n);
    if (sum <= 0n) continue;
    const amt = `${money(sum)} ${cur}`;
    const here = (mem.wallets || []).some((m) => same(m && m.address, w));
    out.push(here
      ? { key: `claim:${w}`, words: tr`${amt} waits for ${shortAddr(w)} to claim.`, short: tr`${amt} waits for ${shortAddr(w)}`, action: { label: tr("Claim"), href: CLAIM_PATH } }
      // not usable here: the button opens the wallet's card in Wallets and
      // money, which offers Use it on this computer
      : { key: `claim:${w}`, words: tr`${amt} waits for ${shortAddr(w)}. Use that wallet on this computer to claim it.`, short: tr`${amt} waits for ${shortAddr(w)}. Use that wallet on this computer to claim it.`, action: { label: tr("Claim from Wallets"), href: "#idp-wallets" } });
  }
  // a recovery under way, of each wallet with one
  for (const w of ws) {
    const a = data[`wl:${w}`];
    const p = ok(a) ? (dataOf(a) || {}).pending : null;
    if (!p || p.kind !== "recovery") continue;
    // no date once past it while the network checks the wallets that signed it
    const when = Number(p.appliesAtMs) > 0 && !pastItsDate(p, ctx.now) ? dateWords(Number(p.appliesAtMs)) : null;
    const here = (mem.wallets || []).find((m) => same(m && m.address, w));
    const own = here ? ownRecovery(p, here) : false;
    out.push({ key: `recovery:${w}`, short: own ? tr`Your recovery of ${shortAddr(w)} is under way` : tr`Check the recovery of ${shortAddr(w)}`, words: own ? tr`Your recovery of ${shortAddr(w)} is under way${when ? `. This computer takes over on ${when}` : ""}.` : tr`A recovery of ${shortAddr(w)} has started${when ? `. It takes over on ${when}` : ""}. If you didn't start it, stop it now.`, action: here ? { label: own ? tr("See your recovery") : tr("Stop it"), href: own ? "/wallet/home" : "/wallet/stop" } : null, alert: !own });
  }
  // a wallet being added, waiting for its own signature (this tab)
  const held = heldJoin(S, id.principalId, ctx.now);
  if (held) out.push({ key: "join", short: tr`Finish adding ${shortAddr(held.next || held.joining)}`, words: tr`${shortAddr(held.next || held.joining)} is being added and needs its signature.`, action: ctx.can ? { label: tr("Finish adding"), href: "/identity/wallets/add" } : null });
  // a merge: waiting for its signatures, or started with steps still to run
  if (mergesOpen(ctx.idv && ctx.idv.ops)) {
    if (id.merge) out.push({ key: "merge", short: tr("Finish a merge into this identity"), words: tr("A merge into this identity has started. Some of its steps are still to run."), action: ctx.can ? { label: tr("Finish the merge"), href: MERGE_STEP_PATH } : null });
    else if (ctx.can && heldMergeOf(S, id.principalId, ctx.now)) out.push({ key: "merge-sign", short: tr("Sign the merge"), words: tr("A merge is waiting for its signatures."), action: { label: tr("Go on signing"), href: MERGE_PATH } });
  }
  // a 6529 wallet of this computer whose setting up didn't go through: the
  // node says it has no rules and its rules were refused or never arrived
  for (const m of mem.wallets || []) {
    const a = m && m.address ? data[`wl:${lc(m.address)}`] : undefined;
    if (!a || !ws.includes(lc(m.address))) continue;
    const noRules = isFailed(a) ? a.status === 404 : !(dataOf(a) || {}).policy;
    const rules = (m.activity || []).find((x) => x && x.kind === "rules");
    if (noRules && rules && (rules.state === "failed" || rules.state === "gone")) out.push({ key: `setup:${lc(m.address)}`, short: tr`Finish setting up ${shortAddr(m.address)}`, words: tr`Setting up your 6529 wallet ${shortAddr(m.address)} didn't finish.`, action: { label: tr("Finish setting it up"), href: "/wallet/home" } });
  }
  // payments of shared wallets waiting for one of its wallets to approve
  for (const k of Object.keys(data).filter((x) => x.startsWith("prop:"))) {
    const p = ok(data[k]) ? dataOf(data[k]) : null;
    if (!p || !p.takesApprovals) continue;
    const me = (p.members || []).find((m) => m && ws.includes(lc(m.address)));
    if (!me || me.approved) continue;
    // the shared wallet by its handle or address, and how many of its
    // members have approved so far (memberApprovals; the number it needs
    // comes from its money rule, which the page doesn't count up)
    const id = k.slice(5), acct = lc(p.account);
    const listed = Object.keys(data).filter((x) => x.startsWith("props:")).flatMap((x) => (ok(data[x]) && Array.isArray(dataOf(data[x])) ? dataOf(data[x]) : [])).find((r) => r && lc(r.proposalId) === id);
    const memRow = ws.flatMap((w) => memberAccounts(data[`mem:${w}`])).find((r) => r && lc(r.account) === acct);
    const name = memRow && typeof memRow.handle === "string" && memRow.handle ? displayHandle(memRow.handle) : /^0x[0-9a-f]+$/.test(acct) ? shortAddr(acct) : null;
    const from = name ? `shared wallet ${name}` : "a shared wallet you're a member of";
    // the payment itself, as the proposal (else its row) gives it: how
    // much, and to which wallet or identity
    const act = [p.action, listed && listed.action].find((x) => x && typeof x === "object" && /^\d+$/.test(String(x.amount || ""))) || null;
    const much = act ? ` of ${money(BigInt(act.amount))} ${cur}` : "";
    const dest = act && act.to && typeof act.to === "object" ? act.to.address || act.to.account || null : null;
    const to = typeof dest === "string" && /^0x[0-9a-f]+$/.test(lc(dest)) ? ` to ${shortAddr(lc(dest))}` : "";
    const said = `A payment${much} from ${from}${to} waits for your approval.${approvedSoFar(listed)}`;
    out.push({ key: k, short: said, words: said, action: { label: tr("Open the payment"), href: `/proposal/${id}` } });
  }
  // a wallet this node started making and didn't finish, in any window of
  // it: last, and only while that wallet isn't one of the identity's
  // shown once the chain's reads of it answered, and not once done; where
  // this browser doesn't hold the wallet's passkey, not once its rules and
  // identity are on the chain either; Finish only where the passkey is
  const pend = mem.pending && /^0x[0-9a-f]{40}$/.test(lc(mem.pending.address)) && !pendingDone(S, mem.pending.address) ? mem.pending : null;
  const seen = pend ? pendChainOf(S, pend.address) : null;
  const here = pend ? holdsPasskey(ownMemory(), pend.address) : false;
  const read = !!(seen && "rules" in seen && "identity" in seen);
  if (ctx.mine && pend && read && !ws.includes(lc(pend.address)) && (here || !(seen.rules && seen.identity))) {
    const day = Number(pend.startedMs) > 0 ? when(Number(pend.startedMs)).split(",")[0] : null;
    const started = day ? `You started a wallet on ${day}` : "You started a wallet";
    out.push({ key: `signup:${lc(pend.address)}`, short: here ? started : tr`${started} in another window`, words: here ? `${started}. Finish it.` : tr`${started} in another window. Finish it there.`, action: here && ctx.can ? { label: tr("Finish the wallet"), href: "/wallet/new" } : null });
  }
  return out;
}
// an amount as the wallet cards write it: two decimals ("25.00")
const money = (units) => amount(units.toString(), { dp: 2 });
// " 1 member has approved so far." from a proposal row's memberApprovals
// (the members who have approved); nothing at 0 or where it doesn't say
export function approvedSoFar(row) {
  const n = row && Number(row.memberApprovals);
  return Number.isInteger(n) && n > 0 ? tr` ${n} ${n === 1 ? "member has" : "members have"} approved so far.` : "";
}
const safeMemory = (S) => { try { return loadMemory(S) || { wallets: [] }; } catch (_) { return { wallets: [] }; } };

// ---------------------------------------------------------------- the section
// The section is the box beside the name, on the first screen (idwho.js):
// one line and one action for each item. Nothing more is drawn here.
export function render() {
  return null;
}
