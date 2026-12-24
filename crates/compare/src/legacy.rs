//! T1's reproduction on the node: the legacy comparator emulation (P38
//! §3.3.2 group T1, §3.3.3 L3).
//!
//! T1 explains a difference only when the identity has two or more
//! movements of one token inside one block (the signature,
//! [`crate::movement`]) **and** the legacy order, run over the true rows,
//! reproduces the live value. This module is that run. It mirrors
//! `vectors/tdh/legacy.py`, the emulation of
//! `6529seize-backend` `src/tdhLoop/tdh.ts` `getTokenDatesFromConsolidation`:
//!
//! - **Rows.** The cycle's canonical transfers of one token in blocks
//!   `<= B` that touch the identity's cluster, without self-transfers and
//!   zero amounts. With the `MERGE_ROWS` switch they are merged per
//!   `(tx, from, to)` with their amounts summed, as live ingestion does
//!   (BUG-3; DEV-1 keeps one transfer per log).
//! - **Order.** With the `ORDER_LEGACY` switch, the rows are sorted by
//!   timestamp, and inside one timestamp by the wallet-relative comparator
//!   (`tdh.ts:731-767`): rows from the cluster's other wallets first, then
//!   credits to the wallet, then the rest. Rows the comparator leaves equal
//!   keep their pre-sort order, which live takes from `Promise.all` and SQL
//!   without `ORDER BY` (BUG-2): every order of them is enumerated, up to 8!
//!   per group; beyond that 10^5 orders are sampled and the result is marked
//!   BOUNDED. (Credits to the wallet, which the inconsistent comparator
//!   orders arbitrarily, BUG-1, append copies of one timestamp, so their
//!   order cannot change a stack.) Without the switch the rows are processed
//!   in canonical order.
//! - **Replay.** Each wallet of the cluster is computed on its own, as live
//!   does: a credit from outside appends copies, a move inside the cluster
//!   carries the moved copies, a debit removes copies from the end. A debit
//!   from a wallet that has received nothing yet would throw in live
//!   (`splice` on `undefined`, BUG-1, vector 16): that order produces no
//!   value. A debit of more copies than the wallet holds would remove fewer
//!   (BUG-14, group T9, not T1): that order is not a T1 explanation either,
//!   so every value T1 reproduces has our balances. A balance difference is
//!   never T1. (The two failures are told apart for the record only: either
//!   way the order is dropped. Every row moves at least one copy, so a
//!   wallet with no array would also underflow; `apply` reports it as the
//!   crash that live has.)
//! - **Sinks.** An identity of a sink (the registry's `sinks`, ZERO and
//!   DEAD under `tdh-v1.4`) is never emulated. Sinks are
//!   credit-only accounts (P26 §3.4): every row into one in a block appends
//!   copies of that block's timestamp, so no order inside the block changes
//!   a sink's values, and a sink's difference is never T1 (nor does any
//!   movement give a sink a signature, [`crate::movement`]).
//!
//! The emulation replaces only the identity's signature tokens: any other
//! token has at most one row per block touching the cluster, so its live
//! order is the canonical one. The record built from the emulated token
//! values (boost, finals, per-collection sums, every token field) must equal
//! the live record in every compared field.
//!
//! **Causes** (P38 §3.3.1: class A if any cause is a deviation, B if all are
//! legacy defects). The single-axis switch sets are tried in order:
//! `ORDER_LEGACY`, `MERGE_ROWS`, both. Each switch undoes a deliberate
//! deviation, so a T1 explanation always holds one and is class A:
//!
//! - `ORDER_LEGACY` undoes **DEV-2**, TDH v1.4's order inside a block:
//!   canonical across transactions, netted within one (P26 §7.1, D131).
//!   Legacy never nets, and neither does this emulation; a token sent out
//!   and back in one transaction now gives TDH v1.4 the legacy value, so it
//!   is no difference, while the same round trip across two transactions
//!   of one block still is. When other legacy orders give other values,
//!   the live value is one draw of the nondeterministic pre-sort,
//!   **BUG-2**, listed with DEV-2. When every reproducing order sorts a
//!   cluster wallet's debit before the credit that funds it (the
//!   inconsistent comparator, P26 BUG-1: "that copy's age is moved
//!   instead"), **BUG-1** is listed too, whether the order is determined
//!   or not.
//! - `MERGE_ROWS` undoes **DEV-1**, one transfer per log, and adds
//!   **BUG-3**, live ingestion's merge.

use crate::class::Cause;
use crate::record::{diff_records, CmpRecord, FieldCounts, Level};
use std::collections::{BTreeMap, BTreeSet};
use tdh_core::consolidation::ClusterMap;
use tdh_core::eligibility::Eligibility;
use tdh_core::holdings::{self, Stack, TokenValues};
use tdh_core::registry::Registry;
use tdh_core::scores;
use tdh_core::types::{Address, TokenKey, Transfer, ZERO};

/// Orders enumerated per same-timestamp group before sampling.
pub const MAX_ENUMERATED: u64 = 40_320; // 8!
/// Orders sampled per group beyond that.
pub const SAMPLES: usize = 100_000;
/// Distinct states kept per token before the result is BOUNDED.
const MAX_STATES: usize = 100_000;
/// State-order replays per same-timestamp group before the orders are cut
/// and the result is BOUNDED.
const MAX_WORK: usize = 5_000_000;

/// What the emulation needs from our cycle.
pub struct LegacyContext<'a> {
    pub transfers: &'a [Transfer],
    pub cutoff_block: u64,
    pub cutoff_timestamp: u64,
    pub clusters: &'a ClusterMap,
    pub elig: &'a Eligibility,
    pub reg: &'a Registry,
}

/// A switch of P38 §3.3.2's T1 row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Switch {
    OrderLegacy,
    MergeRows,
}

impl Switch {
    pub fn key(&self) -> &'static str {
        match self {
            Switch::OrderLegacy => "ORDER_LEGACY",
            Switch::MergeRows => "MERGE_ROWS",
        }
    }
}

/// A reproduction of the live record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reproduction {
    pub switches: Vec<Switch>,
    pub causes: Vec<Cause>,
    /// Some group had more than 8! orders and was sampled.
    pub bounded: bool,
}

/// One row as the legacy code sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    ts: u64,
    from: Address,
    to: Address,
    count: u128,
    tx: [u8; 32],
    /// Canonical position of the row (its first log when merged).
    pos: (u64, u64, u64, u64),
}

/// The rows of `token` touching `cluster`.
fn rows(ctx: &LegacyContext<'_>, token: &TokenKey, cluster: &[Address], merge: bool) -> Vec<Row> {
    let mut out: Vec<Row> = ctx
        .transfers
        .iter()
        .filter(|t| t.block <= ctx.cutoff_block && t.token_key() == *token)
        .filter(|t| t.from != t.to && t.amount > 0)
        .filter(|t| cluster.contains(&t.from) || cluster.contains(&t.to))
        .map(|t| Row { ts: t.timestamp, from: t.from, to: t.to, count: t.amount, tx: t.tx_hash, pos: t.order_key() })
        .collect();
    out.sort_by_key(|r| r.pos);
    if merge {
        let mut merged: Vec<Row> = Vec::with_capacity(out.len());
        for r in out {
            match merged.iter_mut().find(|m| m.tx == r.tx && m.from == r.from && m.to == r.to) {
                Some(m) => m.count += r.count,
                None => merged.push(r),
            }
        }
        out = merged;
    }
    out
}

/// The stacks of the cluster's wallets during one wallet's replay; `None`
/// is a wallet with no array yet (`undefined` in live).
type State = BTreeMap<Address, Vec<u64>>;

/// Why an order produced no value.
enum Fail {
    /// `splice` on `undefined`: live throws.
    Crash,
    /// A debit larger than the stack (BUG-14).
    Underflow,
}

fn apply(state: &mut State, r: &Row, cluster: &[Address], burn_tx: &[u8; 32], wallet: Address) -> Result<(), Fail> {
    if wallet == ZERO && r.tx == *burn_tx {
        return Ok(());
    }
    let from_in = cluster.contains(&r.from);
    let to_in = cluster.contains(&r.to);
    let n = usize::try_from(r.count).map_err(|_| Fail::Underflow)?;
    let take = |state: &mut State, w: &Address| -> Result<Vec<u64>, Fail> {
        let s = state.get_mut(w).ok_or(Fail::Crash)?;
        if s.len() < n {
            return Err(Fail::Underflow);
        }
        Ok(s.split_off(s.len() - n))
    };
    if to_in {
        if !from_in {
            state.entry(r.to).or_default().extend(std::iter::repeat_n(r.ts, n));
        } else {
            let moved = take(state, &r.from)?;
            state.entry(r.to).or_default().extend(moved);
        }
    } else if from_in {
        take(state, &r.from)?;
    }
    Ok(())
}

/// The comparator class of a row for `wallet`: 0 from another cluster
/// wallet, 1 a credit to the wallet, 2 the rest.
fn class(r: &Row, wallet: Address, cluster: &[Address]) -> u8 {
    if r.from != wallet && cluster.contains(&r.from) {
        0
    } else if r.to == wallet {
        1
    } else {
        2
    }
}

/// All orders of `items` (by index), or a sample of them.
fn orders(n: usize, seed: u64) -> (Vec<Vec<usize>>, bool) {
    let total: u64 = (1..=n as u64).try_fold(1u64, |a, b| a.checked_mul(b)).unwrap_or(u64::MAX);
    if total <= MAX_ENUMERATED {
        let mut out = Vec::new();
        let mut p: Vec<usize> = (0..n).collect();
        permute(&mut p, 0, &mut out);
        (out, false)
    } else {
        let mut state = seed;
        let mut out = Vec::with_capacity(SAMPLES);
        out.push((0..n).collect());
        for _ in 1..SAMPLES {
            let mut p: Vec<usize> = (0..n).collect();
            for i in (1..n).rev() {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                p.swap(i, (z % (i as u64 + 1)) as usize);
            }
            out.push(p);
        }
        (out, true)
    }
}

fn permute(p: &mut Vec<usize>, k: usize, out: &mut Vec<Vec<usize>>) {
    if k == p.len() {
        out.push(p.clone());
        return;
    }
    for i in k..p.len() {
        p.swap(k, i);
        permute(p, k + 1, out);
        p.swap(k, i);
    }
}

/// The legacy orders of one same-timestamp group for `wallet`, each with
/// whether it sorts a cluster wallet's debit before a credit to that wallet.
fn group_orders(group: &[Row], wallet: Address, cluster: &[Address], legacy: bool) -> (Vec<(Vec<Row>, bool)>, bool) {
    if !legacy || group.len() < 2 {
        return (vec![(group.to_vec(), false)], false);
    }
    let by = |c: u8| -> Vec<Row> { group.iter().filter(|r| class(r, wallet, cluster) == c).copied().collect() };
    let (c0, c1, c2) = (by(0), by(1), by(2));
    let seed = group[0].ts ^ u64::from_be_bytes(wallet.0[..8].try_into().expect("8 bytes"));
    let (o0, b0) = orders(c0.len(), seed);
    let (o2, b2) = orders(c2.len(), seed.rotate_left(17));
    let mut out = Vec::new();
    for a in &o0 {
        for b in &o2 {
            let mut v: Vec<Row> = a.iter().map(|&i| c0[i]).collect();
            v.extend(c1.iter().copied());
            v.extend(b.iter().map(|&i| c2[i]));
            let inverted = v.iter().enumerate().any(|(i, r)| {
                cluster.contains(&r.from) && r.from != wallet && v[i + 1..].iter().any(|later| later.to == r.from)
            });
            out.push((v, inverted));
            if out.len() >= SAMPLES {
                return (out, true);
            }
        }
    }
    (out, b0 || b2)
}

/// One wallet's possible stacks for `token`: each distinct stack with
/// whether every order that gives it needs the comparator's inversion
/// (BUG-1).
struct WalletOutcomes {
    stacks: BTreeMap<Vec<u64>, bool>,
    bounded: bool,
}

fn wallet_outcomes(
    ctx: &LegacyContext<'_>,
    rows: &[Row],
    cluster: &[Address],
    wallet: Address,
    legacy: bool,
) -> WalletOutcomes {
    let mut states: BTreeMap<State, bool> = BTreeMap::new();
    states.insert(State::new(), false);
    let mut bounded = false;
    let mut i = 0;
    while i < rows.len() {
        let mut j = i + 1;
        while j < rows.len() && rows[j].ts == rows[i].ts {
            j += 1;
        }
        let (mut group_orders, b) = group_orders(&rows[i..j], wallet, cluster, legacy);
        bounded |= b;
        let budget = (MAX_WORK / states.len().max(1)).max(1);
        if group_orders.len() > budget {
            group_orders.truncate(budget);
            bounded = true;
        }
        let mut next: BTreeMap<State, bool> = BTreeMap::new();
        for (state, inverted) in &states {
            for (order, inv) in &group_orders {
                let mut s = state.clone();
                if order.iter().try_for_each(|r| apply(&mut s, r, cluster, &ctx.reg.firstgm_burn_tx, wallet)).is_ok() {
                    let needs = *inverted || *inv;
                    let e = next.entry(s).or_insert(needs);
                    *e = *e && needs;
                }
            }
            if next.len() > MAX_STATES {
                bounded = true;
                break;
            }
        }
        states = next;
        i = j;
    }
    let mut stacks: BTreeMap<Vec<u64>, bool> = BTreeMap::new();
    for (s, inv) in states {
        let e = stacks.entry(s.get(&wallet).cloned().unwrap_or_default()).or_insert(inv);
        *e = *e && inv;
    }
    WalletOutcomes { stacks, bounded }
}

/// The token values of one wallet's stack. An ineligible token has none.
/// (`tdh_core`'s eligibility gives rates only to eligible tokens, so the
/// rate lookup below would refuse it as well; the eligibility check states
/// the rule rather than relying on that.)
fn values(ctx: &LegacyContext<'_>, token: &TokenKey, stack: &[u64]) -> Option<TokenValues> {
    if stack.is_empty() || !ctx.elig.eligible.contains(token) {
        return None;
    }
    let rate = *ctx.elig.rates.get(token)?;
    let mut s = Stack::default();
    for &ts in stack {
        s.push(ts, 1);
    }
    holdings::token_values(&s, ctx.cutoff_timestamp, ctx.reg, rate).ok()
}

/// Possible token values keyed by `(balance, raw, base)`, each with
/// whether every order that gives it needs the comparator's inversion.
type Sums = BTreeMap<Option<(u128, u128, u128)>, (TokenValues, bool)>;

/// The possible values of `token` for the record (a sum over `wallets`),
/// each with whether it needs the inversion, and whether the legacy result
/// is deterministic.
struct TokenOutcomes {
    values: Sums,
    deterministic: bool,
    bounded: bool,
}

fn token_outcomes(
    ctx: &LegacyContext<'_>,
    token: &TokenKey,
    cluster: &[Address],
    wallets: &[Address],
    switches: &[Switch],
) -> TokenOutcomes {
    let legacy = switches.contains(&Switch::OrderLegacy);
    let rows = rows(ctx, token, cluster, switches.contains(&Switch::MergeRows));
    let mut combos: Sums = BTreeMap::new();
    combos.insert(Some((0, 0, 0)), (TokenValues::default(), false));
    let mut bounded = false;
    let mut deterministic = true;
    for w in wallets {
        let o = wallet_outcomes(ctx, &rows, cluster, *w, legacy);
        bounded |= o.bounded;
        let per: Vec<(Option<TokenValues>, bool)> =
            o.stacks.iter().map(|(s, inv)| (values(ctx, token, s), *inv)).collect();
        let distinct: BTreeSet<Option<(u128, u128, u128)>> =
            per.iter().map(|(v, _)| v.map(|v| (v.balance, v.raw, v.base))).collect();
        deterministic &= distinct.len() <= 1;
        let mut next: Sums = BTreeMap::new();
        for (sum, inv_a) in combos.values() {
            for (v, inv_b) in &per {
                // This sum runs over the wallets of one cluster, so it
                // overflows only where `tdh_core`'s record would.
                let Ok(total) = sum.add(&v.unwrap_or_default()) else {
                    return TokenOutcomes { values: BTreeMap::new(), deterministic, bounded: true };
                };
                let key = Some((total.balance, total.raw, total.base));
                let needs = *inv_a || *inv_b;
                let e = next.entry(key).or_insert((total, needs));
                e.1 = e.1 && needs;
            }
        }
        if next.is_empty() {
            return TokenOutcomes { values: BTreeMap::new(), deterministic, bounded };
        }
        if next.len() > MAX_STATES {
            bounded = true;
        }
        combos = next;
    }
    TokenOutcomes { values: combos, deterministic, bounded }
}

/// Try to reproduce `live` from our record `ours` by emulating the legacy
/// order on the signature tokens `sig` (P38 §3.3.2, T1). `None` when no
/// switch set reproduces every compared field.
pub fn reproduce(
    ctx: &LegacyContext<'_>,
    level: Level,
    ours_tokens: &BTreeMap<TokenKey, TokenValues>,
    ours_wallets: &[Address],
    live: &CmpRecord,
    sig: &BTreeSet<TokenKey>,
) -> Option<Reproduction> {
    if sig.is_empty() || ours_wallets.iter().any(|w| ctx.reg.is_sink(w)) {
        return None;
    }
    let (cluster, wallets): (Vec<Address>, Vec<Address>) = match level {
        Level::Identity => (ours_wallets.to_vec(), ours_wallets.to_vec()),
        Level::Wallet => {
            let w = *ours_wallets.first()?;
            (ctx.clusters.members(&w), vec![w])
        }
    };
    let sets: [&[Switch]; 3] =
        [&[Switch::OrderLegacy], &[Switch::MergeRows], &[Switch::OrderLegacy, Switch::MergeRows]];
    for switches in sets {
        let mut tokens = ours_tokens.clone();
        let mut bounded = false;
        let mut deterministic = true;
        let mut inverted = false;
        let mut ok = true;
        for k in sig {
            let o = token_outcomes(ctx, k, &cluster, &wallets, switches);
            bounded |= o.bounded;
            deterministic &= o.deterministic;
            let want = live.tokens.get(k).map(|t| (u128::from(t.balance), u128::from(t.raw), u128::from(t.base)));
            let want = want.or(Some((0, 0, 0)));
            match o.values.get(&want) {
                Some((v, inv)) => {
                    inverted |= *inv;
                    if v.balance == 0 {
                        tokens.remove(k);
                    } else {
                        tokens.insert(*k, *v);
                    }
                }
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        // The whole record, every compared field.
        let Ok(rec) = scores::make_record(String::new(), ours_wallets.to_vec(), tokens, ctx.elig, ctx.reg) else {
            continue;
        };
        let built = CmpRecord::from_ours(&rec, ctx.elig);
        if !diff_records(level, &built, live, &mut FieldCounts::default()).is_empty() {
            continue;
        }
        let mut causes = Vec::new();
        if switches.contains(&Switch::OrderLegacy) {
            causes.push(Cause::dev(2));
            if !deterministic {
                causes.push(Cause::bug(2));
            }
            if inverted {
                causes.push(Cause::bug(1));
            }
        }
        if switches.contains(&Switch::MergeRows) {
            causes.push(Cause::dev(1));
            causes.push(Cause::bug(3));
        }
        causes.sort();
        return Some(Reproduction { switches: switches.to_vec(), causes, bounded });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tdh_core::bignum::U256;
    use tdh_core::types::Collection;

    fn row(from: Address, to: Address, count: u128) -> Row {
        Row { ts: 7, from, to, count, tx: [1; 32], pos: (1, 0, 0, 0) }
    }

    /// Verifier mutant `X legacy crash as empty`: the two ways an order
    /// fails are reported as what live does. Both drop the order (module
    /// documentation), so only the reason tells them apart.
    #[test]
    fn a_debit_from_no_array_crashes_and_a_short_stack_underflows() {
        let (w, x, out) = (Address([1; 20]), Address([2; 20]), Address([9; 20]));
        let cluster = [w, x];
        let mut s = State::new();
        // x has received nothing: `splice` on `undefined`.
        assert!(matches!(apply(&mut s, &row(x, w, 1), &cluster, &[0; 32], w), Err(Fail::Crash)));
        // x holds one copy and sends two: live removes one (BUG-14).
        apply(&mut s, &row(out, x, 1), &cluster, &[0; 32], w).ok().unwrap();
        assert!(matches!(apply(&mut s, &row(x, w, 2), &cluster, &[0; 32], w), Err(Fail::Underflow)));
        assert!(apply(&mut s, &row(x, w, 1), &cluster, &[0; 32], w).is_ok());
        assert_eq!(s[&w], vec![7]);
    }

    /// Verifier mutant `X legacy ineligible counted`: an ineligible token
    /// has no value, even where the eligibility it is given lists a rate
    /// for it (which `tdh_core`'s never does).
    #[test]
    fn an_ineligible_token_has_no_value() {
        let reg = Registry::v1_0();
        let k = (Collection::Memes, U256::from_u128(1));
        let mut elig = tdh_core::eligibility::evaluate(&BTreeMap::new(), &BTreeMap::new(), &reg, 1_000_000).unwrap();
        elig.rates.insert(k, 394);
        let clusters = ClusterMap::default();
        let value = |elig: &Eligibility| {
            let ctx = LegacyContext {
                transfers: &[],
                cutoff_block: 10,
                cutoff_timestamp: 1_000_000,
                clusters: &clusters,
                elig,
                reg: &reg,
            };
            values(&ctx, &k, &[10]).map(|v| v.balance)
        };
        assert_eq!(value(&elig), None);
        elig.eligible.insert(k);
        assert_eq!(value(&elig), Some(1));
    }

    #[test]
    fn orders_enumerate_up_to_eight_factorial() {
        assert_eq!(orders(0, 1).0.len(), 1);
        assert_eq!(orders(3, 1).0.len(), 6);
        let (o, b) = orders(8, 1);
        assert_eq!((o.len(), b), (40_320, false));
        let (o, b) = orders(9, 1);
        assert_eq!((o.len(), b), (SAMPLES, true));
        assert_eq!(o[0], (0..9).collect::<Vec<_>>());
    }
}
