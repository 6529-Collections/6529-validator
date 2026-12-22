// A 6529 wallet's rules (Policy version 2, DESIGN.md B4) as the page builds
// and reads them: the default rules, the EVERYDAY bucket, the lock and the
// recovery delay. No DOM here: wallet.js draws, this decides. Every figure
// follows the chain's own arithmetic (the spec's passkeys.py), so what a
// screen says is what validators will do.

export const MONEY = 1, POLICY = 2, RECOVERY = 3, EVERYDAY = 4, STOP = 5;
export const WALLET = 1, ACCOUNT = 2, HELPER = 3, HELPER_ACCOUNT = 4;
export const MEMBER = 1, ALL = 2, ANY = 3, AT_LEAST = 4;
export const SOLO_NONE = 255;
export const DAY_MS = 86_400_000;
export const LOCK_MS = 7 * DAY_MS;
export const POLICY_DELAY_MS = 2 * DAY_MS;
export const BASE = 10n ** 18n;
export const DEFAULT_LIMIT = 100n * BASE;       // question 4: proposed
export const DEFAULT_RECOVERY_DAYS = 7;          // personal wallet; 30 for shared
export const isHelper = (kind) => kind === HELPER || kind === HELPER_ACCOUNT;
export const addressWord = (a) => "0x" + "0".repeat(24) + String(a).slice(2).toLowerCase();
export const wordAddress = (w) => "0x" + String(w).slice(-40).toLowerCase();

// ---------------------------------------------------------------- proxy TDH under a wallet's own rules
// The class each change to proxy TDH falls in for a wallet with its own
// rules (1.29): giving proxy TDH and a proxy's new end date are POLICY at every
// rule version. Before 12 the chain reads all four as POLICY; from rule
// version 12 it reads them with wallet_op_in(…, Rules::ptdh_classes()):
// ending a proxy, from either side, is a revoke, as CAPABILITY_REVOKE
// is, which any one member that isn't a helper signs, locked or not, or
// signers that meet MONEY; and rating with proxy TDH is EVERYDAY, which
// the chain refuses while the wallet is locked unless MONEY's signers sign.
export const PTDH_WALLET_FROM = 12;
export const REVOKE = "revoke";
export function ptdhWalletClass(op, rv) {
  const late = Number(rv) >= PTDH_WALLET_FROM;
  switch (op) {
    case "PTDH_GRANT":
    case "PTDH_END_SET": return POLICY;
    case "PTDH_REVOKE": return late ? REVOKE : POLICY;
    case "PTDH_RATE": return late ? EVERYDAY : POLICY;
    default: return null;
  }
}

// ---------------------------------------------------------------- building rules
// spec: ["M", i] | ["ALL", [..]] | ["ANY", [..]] | ["K", k, [..]]: a flat node
// list in post order, MEMBER nodes shared (as the spec's nodes_of).
export function nodesOf(spec) {
  const out = [], memo = new Map();
  const go = (n) => {
    if (n[0] === "M") {
      if (!memo.has(n[1])) { memo.set(n[1], out.length); out.push({ op: MEMBER, inputs: [], arg: [n[1]] }); }
      return memo.get(n[1]);
    }
    const kids = n[n.length - 1].map(go);
    out.push({ op: { ALL, ANY, K: AT_LEAST }[n[0]], inputs: kids, arg: n[0] === "K" ? [n[1]] : [] });
    return out.length - 1;
  };
  go(spec);
  return out;
}
const hexArg = (a) => "0x" + a.map((x) => x.toString(16).padStart(2, "0")).join("");
// The policy as the draft's body takes it (field names of P61's Policy2).
// members: [[kind, address]]; rules: [[class, spec]].
export function makePolicy2(members, rules, dailyLimit, days, solo = SOLO_NONE) {
  const nodes = [];
  for (const [cls, spec] of [...rules].sort((a, b) => a[0] - b[0])) {
    for (const n of nodesOf(spec)) nodes.push({ class: cls, op: n.op, inputs: n.inputs, arg: hexArg(n.arg) });
  }
  return {
    version: 2,
    members: members.map(([kind, a]) => ({ kind, id: addressWord(a) })),
    nodes,
    dailyLimit: BigInt(dailyLimit).toString(),
    recoveryDelayDays: days,
    soloStop: solo,
  };
}
// The everyday place: one device's passkey, or several that count as one
// (DESIGN Part C 1.3: copies that may sync through one account are ANY).
const everydaySpec = (n) => (n === 1 ? ["M", 0] : ["ANY", Array.from({ length: n }, (_, i) => ["M", i])]);

// The sign-up rules: the everyday signers P (indexes 0..), the backup B.
// MONEY, POLICY and STOP need P and B; RECOVERY is B alone; the phone may
// stop one recovery in 30 days alone (soloStop), as the spec's two-signer
// policy has it.
// Without a contact the rules always name a solo stop (safety finding
// M1): `solo`, the index of the device making the change, by default the
// first.
export function twoSignerPolicy(everyday, backup, { dailyLimit = DEFAULT_LIMIT, days = DEFAULT_RECOVERY_DAYS, solo = 0 } = {}) {
  const p = everydaySpec(everyday.length), bi = everyday.length;
  const both = ["ALL", [p, ["M", bi]]];
  const members = [...everyday.map((a) => [WALLET, a]), [WALLET, backup]];
  if (!(solo >= 0 && solo < everyday.length)) throw new Error("the solo stop names an everyday device");
  return makePolicy2(members, [[MONEY, both], [POLICY, both], [RECOVERY, ["M", bi]], [EVERYDAY, p], [STOP, both]], dailyLimit, days, solo);
}
// The default rules once the recovery contact R (a helper) is added (B4's
// table): EVERYDAY P; MONEY P + B; POLICY P + B or P + R; RECOVERY B or R;
// STOP B, or P + R.
export function defaultPolicy(everyday, backup, contact, { dailyLimit = DEFAULT_LIMIT, days = DEFAULT_RECOVERY_DAYS, contactKind = HELPER } = {}) {
  const p = everydaySpec(everyday.length), bi = everyday.length, ri = bi + 1;
  const members = [...everyday.map((a) => [WALLET, a]), [WALLET, backup], [contactKind, contact]];
  return makePolicy2(members, [
    [MONEY, ["ALL", [p, ["M", bi]]]],
    [POLICY, ["ANY", [["ALL", [p, ["M", bi]]], ["ALL", [p, ["M", ri]]]]]],
    [RECOVERY, ["ANY", [["M", bi], ["M", ri]]]],
    [EVERYDAY, p],
    [STOP, ["ANY", [["M", bi], ["ALL", [p, ["M", ri]]]]]],
  ], dailyLimit, days, SOLO_NONE);
}

// The rules as a POLICY_SET body takes them, from a read (which may carry
// more), with `changes` applied.
export const policyBody = (pol, changes = {}) => ({
  version: 2,
  members: pol.members.map((m) => ({ kind: m.kind, id: m.id })),
  nodes: pol.nodes.map((n) => ({ class: n.class, op: n.op, inputs: n.inputs, arg: n.arg })),
  dailyLimit: String(pol.dailyLimit), recoveryDelayDays: pol.recoveryDelayDays, soloStop: soloOf(pol), ...changes,
});
// The route says null for "no solo stop"; the body's field is 255.
export const soloOf = (pol) => (pol.soloStop === undefined || pol.soloStop === null ? SOLO_NONE : pol.soloStop);

// ---------------------------------------------------------------- reading rules
// A rule's class run as a tree: evaluate whether `signers` (a set of member
// indexes) meet it.
export function runOf(pol, cls) { return pol.nodes.filter((n) => n.class === cls); }
const argOf = (n) => (Array.isArray(n.arg) ? n.arg : (String(n.arg).replace(/^0x/, "").match(/../g) || []).map((x) => parseInt(x, 16)));
export function meets(pol, cls, signers) {
  const run = runOf(pol, cls);
  if (!run.length) return false;
  const val = [];
  run.forEach((n, i) => {
    const ins = n.inputs.map((j) => val[j]);
    val[i] = n.op === MEMBER ? signers.has(argOf(n)[0]) : n.op === ALL ? ins.every(Boolean) : n.op === ANY ? ins.some(Boolean) : n.op === AT_LEAST ? ins.filter(Boolean).length >= argOf(n)[0] : false;
  });
  return val[val.length - 1];
}
// Which members are the everyday signers (P), the backups (B) and the
// helpers (R): P are EVERYDAY's members; R the helpers; B every other
// member MONEY names.
export function rolesOf(pol) {
  const membersIn = (cls) => new Set(runOf(pol, cls).filter((n) => n.op === MEMBER).map((n) => argOf(n)[0]));
  const ev = membersIn(EVERYDAY), money = membersIn(MONEY);
  const out = { everyday: [], backup: [], helper: [], other: [] };
  pol.members.forEach((m, i) => {
    const role = isHelper(m.kind) ? "helper" : ev.has(i) ? "everyday" : money.has(i) ? "backup" : "other";
    out[role].push({ index: i, kind: m.kind, address: wordAddress(m.id) });
  });
  return out;
}

// ---------------------------------------------------------------- the EVERYDAY bucket
// B4: elapsed = min(t - atMs, one day); refill = dailyLimit x elapsed / day,
// floor; usedNow = used - refill, or 0; a payment passes iff usedNow + amount
// <= dailyLimit and the wallet keeps everydayReserve after it and its fee.
export function everydayPay({ dailyLimit, used = 0n, atMs = 0, t, amount, balance = null, fee = 0n, reserve = 0n }) {
  const lim = BigInt(dailyLimit), u = BigInt(used), a = BigInt(amount);
  // never negative: the chain's t is never before atMs; a page's clock may be
  const elapsed = BigInt(Math.max(0, Math.min(t - atMs, DAY_MS)));
  const refill = (lim * elapsed) / BigInt(DAY_MS);
  // a day after its last payment the bucket is full, whatever was used
  // (the spec, 30 Nov: so a lowered limit can't leave it over for longer)
  const usedNow = t - atMs >= DAY_MS ? 0n : u > refill ? u - refill : 0n;
  const over = usedNow + a > lim || (balance !== null && BigInt(balance) < a + BigInt(fee) + BigInt(reserve));
  return over ? { passes: false, code: "0x0217", refill, usedNow, record: null } : { passes: true, code: null, refill, usedNow, record: [usedNow + a, t] };
}
// What is left to pay alone at time t: 0 at the least. A limit lowered
// below what was used today ("Lower it: happens at once") leaves nothing,
// never less (0.31.2: a negative here took the Wallet home down).
export function leftNow({ dailyLimit, used = 0n, atMs = 0 }, t) {
  const r = everydayPay({ dailyLimit, used, atMs, t, amount: 0n });
  const left = BigInt(dailyLimit) - r.usedNow;
  return left > 0n ? left : 0n;
}
// The earliest time (ms) at which `amount` fits what is left, or null when
// it is more than the whole limit. Rounded up to the next second.
export function payableAt({ dailyLimit, used = 0n, atMs = 0 }, amount, now) {
  const lim = BigInt(dailyLimit), a = BigInt(amount);
  if (a > lim) return null;
  const usedNow = everydayPay({ dailyLimit: lim, used, atMs, t: now, amount: 0n }).usedNow;
  if (usedNow + a <= lim) return now;
  // need refill(t) >= used - (lim - a), refill(t) = lim * (t - atMs) / DAY;
  // never later than a day after the last payment, when it is full
  const need = BigInt(used) - (lim - a);
  const elapsed = (need * BigInt(DAY_MS) + lim - 1n) / lim;
  const t = atMs + Math.min(Number(elapsed), DAY_MS);
  return Math.ceil(t / 1000) * 1000;
}
// When the whole limit is back.
export const fullAt = (b, now) => payableAt(b, BigInt(b.dailyLimit), now);

// ---------------------------------------------------------------- a waiting change
// Whether a waiting change or recovery `p` (a read's `pending`) still waits
// at `t` ms. Most wait until their date. Some wait for a check instead
// (`waitsForItem`, rule version 19): a contract wallet signed them through
// the wallet it named to sign for it. Such a change waits, whatever its
// date, until the network has checked that wallet. Then it applies, or it
// never does.
export const waitsAt = (p, t) => !!p && (p.waitsForItem === true || Number(p.appliesAtMs) > t);
// Whether `p` still waits for that check after its date: its words then
// name no date.
export const pastItsDate = (p, t) => !!p && p.waitsForItem === true && !(Number(p.appliesAtMs) > t);

// ---------------------------------------------------------------- the lock
// lock: {locker, confirmed, sinceMs, lapseAtMs} or null; recovery: the
// pending recovery {appliesAtMs, starters: [addresses]} or null. An
// unconfirmed lock ends at lapseAtMs, unless a recovery the locker didn't
// start is waiting (B4).
// The wallets route has judged the lock at its read (`live`, `heldByRecovery`,
// null once lapsed); the page only carries that forward to its own clock.
export function lockState(lock, recovery, t) {
  if (!lock) return { locked: false };
  if (lock.confirmed) return { locked: true, confirmed: true, by: lock.locker, lapseAtMs: null };
  const held = lock.heldByRecovery !== undefined ? !!lock.heldByRecovery && !!recovery && waitsAt(recovery, t)
    : !!recovery && waitsAt(recovery, t) && !(recovery.starters || []).some((s) => s.toLowerCase() === String(lock.locker).toLowerCase());
  if (t >= lock.lapseAtMs && !held) return { locked: false, lapsed: true };
  return { locked: true, confirmed: false, by: lock.locker, lapseAtMs: lock.lapseAtMs, held };
}
export const onCooldown = (cooldown, member, t) => (cooldown || []).some((c) => c.member.toLowerCase() === member.toLowerCase() && t < c.untilMs);

// ---------------------------------------------------------------- the recovery delay
// B4: the policy delay (2 days) when the starters still meet RECOVERY with
// any one of them removed and at least one is not a helper; twice the
// recovery delay when every starter is a helper; else the recovery delay.
export function recoveryDelayMs(pol, starters) {
  const set = new Set(starters);
  const kinds = starters.map((i) => pol.members[i].kind);
  const allHelpers = kinds.every(isHelper);
  const robust = starters.length >= 2 && starters.every((i) => meets(pol, RECOVERY, new Set([...set].filter((j) => j !== i)))) && kinds.some((k) => !isHelper(k));
  if (robust) return POLICY_DELAY_MS;
  return (allHelpers ? 2 : 1) * pol.recoveryDelayDays * DAY_MS;
}
