//! Acquisition stacks and per-token values (P26 §7.1-§7.2).
//!
//! A stack is stored run-length encoded: `(timestamp, count)` runs in stack
//! order. Appending `amount` copies of one timestamp is one run, so an
//! ERC-1155 amount of any size costs constant memory; removal "from the end"
//! splits the last runs exactly as removing single entries would.
//!
//! Before the replay, the transfers of each transaction are netted token by
//! token (§7.1 "Transaction netting", D131): every group, sinks netted like
//! any address, sources and destinations in address order, so the result
//! depends only on each transaction's net movement per address. The
//! underflow test runs on the transfers before netting.

use crate::arith;
use crate::consolidation::ClusterMap;
use crate::cycle::whole_days;
use crate::registry::Registry;
use crate::types::{hex, Address, TokenKey, Transfer, ZERO};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stack {
    runs: Vec<(u64, u128)>,
}

impl Stack {
    pub fn len(&self) -> u128 {
        self.runs.iter().map(|r| r.1).sum()
    }

    pub fn runs(&self) -> &[(u64, u128)] {
        &self.runs
    }

    /// Append `count` copies of `ts`.
    pub fn push(&mut self, ts: u64, count: u128) {
        if count == 0 {
            return;
        }
        match self.runs.last_mut() {
            Some(last) if last.0 == ts => last.1 += count,
            _ => self.runs.push((ts, count)),
        }
    }

    /// Append runs in order.
    pub fn extend(&mut self, runs: &[(u64, u128)]) {
        for &(ts, n) in runs {
            self.push(ts, n);
        }
    }

    /// Remove the last `amount` entries and return them in stack order.
    /// `None` (and no change) when the stack has fewer entries.
    pub fn take_last(&mut self, amount: u128) -> Option<Vec<(u64, u128)>> {
        if self.len() < amount {
            return None;
        }
        let mut need = amount;
        let mut taken = Vec::new();
        while need > 0 {
            let last = self.runs.last_mut().expect("length checked");
            if last.1 <= need {
                need -= last.1;
                taken.push(*last);
                self.runs.pop();
            } else {
                last.1 -= need;
                taken.push((last.0, need));
                need = 0;
            }
        }
        taken.reverse();
        Some(taken)
    }
}

/// Stacks per token, then per wallet.
pub type Stacks = BTreeMap<TokenKey, BTreeMap<Address, Stack>>;

/// §7.1: a transfer moves copies when `amount > 0` and `from != to`.
fn moves(t: &Transfer) -> bool {
    t.amount > 0 && t.from != t.to
}

/// §7.1: the underflow test. It runs on the transfers before netting,
/// counting copies in canonical order; the registry's sinks are never
/// debited.
pub fn check_underflow(canonical: &[&Transfer], reg: &Registry) -> Result<(), String> {
    let mut held: BTreeMap<(TokenKey, Address), u128> = BTreeMap::new();
    for t in canonical {
        if !moves(t) {
            continue;
        }
        if !reg.is_sink(&t.from) {
            let h = held.entry((t.token_key(), t.from)).or_insert(0);
            if *h < t.amount {
                return Err(format!(
                    "input invalid: {} holds {} of {}#{} but sends {} (block {}, tx 0x{})",
                    t.from,
                    h,
                    t.collection.name(),
                    t.token,
                    t.amount,
                    t.block,
                    hex(&t.tx_hash)
                ));
            }
            *h -= t.amount;
        }
        if !reg.is_sink(&t.to) {
            let h = held.entry((t.token_key(), t.to)).or_insert(0);
            *h = h.checked_add(t.amount).ok_or("credit accumulation overflows u128")?;
        }
    }
    Ok(())
}

/// One emitted pair of §7.1 netting: `(source, destination, k)`.
pub type NetPair = (Address, Address, u128);

/// §7.1 transaction netting of one (transaction, token) group `m`, the
/// group's moving transfers (D131).
///
/// Every address, a sink included, has `net(w)` = what it receives minus
/// what it sends in `m`. Sources are the `w` with `net(w) < 0` and
/// destinations the `w` with `net(w) > 0`, each list in ascending address
/// order, so the pairs depend only on `net`, never on `m`'s order or its
/// intermediate steps. Pairing repeatedly takes the head source and head
/// destination and moves the smaller remaining amount. A `|net(w)|` of
/// `2^64` or more puts the cycle outside the `tdh-v1.4` range (§7.1, §8.7).
pub fn net_pairs(m: &[&Transfer]) -> Result<Vec<NetPair>, String> {
    // Each amount is below 2^64 (§3.2), so i128 holds the sum of any
    // realistic number of them exactly; checked arithmetic guards the rest.
    let mut net: BTreeMap<Address, i128> = BTreeMap::new();
    let overflow = || "net movement overflows i128".to_string();
    for t in m {
        let amount = i128::try_from(t.amount).map_err(|_| overflow())?;
        let f = net.entry(t.from).or_insert(0);
        *f = f.checked_sub(amount).ok_or_else(overflow)?;
        let r = net.entry(t.to).or_insert(0);
        *r = r.checked_add(amount).ok_or_else(overflow)?;
    }
    let limit: u128 = 1 << 64;
    if let Some((w, n)) = net.iter().find(|(_, n)| n.unsigned_abs() >= limit) {
        let t = m[0];
        return Err(format!(
            "outside the tdh-v1.4 range: net movement {} of {} in {}#{} (block {}, tx 0x{}) is 2^64 or more (P26 §7.1, §8.7)",
            n,
            w,
            t.collection.name(),
            t.token,
            t.block,
            hex(&t.tx_hash)
        ));
    }
    // BTreeMap iterates in ascending address (byte) order, which is the
    // lowercase-hex order of P26 §1.
    let mut sources: Vec<(Address, u128)> =
        net.iter().filter(|(_, n)| **n < 0).map(|(w, n)| (*w, n.unsigned_abs())).collect();
    let mut dests: Vec<(Address, u128)> =
        net.iter().filter(|(_, n)| **n > 0).map(|(w, n)| (*w, n.unsigned_abs())).collect();
    let mut pairs = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < sources.len() && j < dests.len() {
        let k = sources[i].1.min(dests[j].1);
        pairs.push((sources[i].0, dests[j].0, k));
        sources[i].1 -= k;
        dests[j].1 -= k;
        if sources[i].1 == 0 {
            i += 1;
        }
        if dests[j].1 == 0 {
            j += 1;
        }
    }
    Ok(pairs)
}

/// §7.1: net one transaction's transfers, token by token, appending the
/// result to `out`. Every group is netted; there is no trigger condition.
fn net_transaction(group: &[&Transfer], out: &mut Vec<Transfer>) -> Result<(), String> {
    let mut by_token: BTreeMap<TokenKey, Vec<&Transfer>> = BTreeMap::new();
    for t in group {
        if moves(t) {
            by_token.entry(t.token_key()).or_default().push(t);
        }
    }
    let mut pending: BTreeMap<TokenKey, Option<Vec<NetPair>>> = BTreeMap::new();
    for (key, m) in &by_token {
        pending.insert(*key, Some(net_pairs(m)?));
    }
    for t in group {
        if !moves(t) {
            // Zero-amount and self transfers are kept.
            out.push((*t).clone());
            continue;
        }
        // M's first transfer: the emitted pairs take its position, with its
        // block, timestamp and txHash; M's other transfers are dropped.
        let slot = pending.get_mut(&t.token_key()).expect("every moving transfer has a group");
        if let Some(pairs) = slot.take() {
            for (from, to, amount) in pairs {
                out.push(Transfer { from, to, amount, ..(*t).clone() });
            }
        }
    }
    Ok(())
}

/// §7.1 transaction netting (D131). A transaction is the set of transfers
/// with one `(block, txIndex)`; different transactions, even in one block,
/// are not netted. `canonical` must be sorted (§3.3). A transaction of one
/// transfer is its own netting: one source, one destination, its amount.
pub fn net_transactions(canonical: &[&Transfer]) -> Result<Vec<Transfer>, String> {
    let mut out = Vec::with_capacity(canonical.len());
    let mut i = 0;
    while i < canonical.len() {
        let key = (canonical[i].block, canonical[i].tx_index);
        let mut j = i + 1;
        while j < canonical.len() && (canonical[j].block, canonical[j].tx_index) == key {
            j += 1;
        }
        if j - i == 1 {
            out.push(canonical[i].clone());
        } else {
            net_transaction(&canonical[i..j], &mut out)?;
        }
        i = j;
    }
    Ok(out)
}

/// §7.1: replay every transfer with block `<= B` in canonical order, after
/// the underflow test on the transfers as given and transaction netting.
/// `canonical` must already be filtered and sorted (§3.3).
pub fn replay(canonical: &[&Transfer], clusters: &ClusterMap, reg: &Registry) -> Result<Stacks, String> {
    check_underflow(canonical, reg)?;
    let netted = net_transactions(canonical)?;
    let mut stacks: Stacks = BTreeMap::new();
    for t in &netted {
        if t.from == t.to || t.amount == 0 {
            continue;
        }
        let per_wallet = stacks.entry(t.token_key()).or_default();
        let mut moved = None;
        if !reg.is_sink(&t.from) {
            let from_stack = per_wallet.entry(t.from).or_default();
            match from_stack.take_last(t.amount) {
                Some(m) => moved = Some(m),
                None => {
                    return Err(format!(
                        "input invalid: {} holds {} of {}#{} but sends {} (block {}, tx 0x{})",
                        t.from,
                        from_stack.len(),
                        t.collection.name(),
                        t.token,
                        t.amount,
                        t.block,
                        hex(&t.tx_hash)
                    ))
                }
            }
        }
        let to_stack = per_wallet.entry(t.to).or_default();
        if reg.is_sink(&t.to) {
            if !(t.to == ZERO && t.tx_hash == reg.firstgm_burn_tx) {
                to_stack.push(t.timestamp, t.amount);
            }
        } else if moved.is_some() && clusters.same_cluster(&t.from, &t.to) {
            to_stack.extend(&moved.expect("checked"));
        } else {
            to_stack.push(t.timestamp, t.amount);
        }
    }
    Ok(stacks)
}

/// Per wallet and token values of §7.2, plus the count of positive-age
/// copies that the daily rate of §8.6 needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TokenValues {
    pub balance: u128,
    pub raw: u128,
    pub base: u128,
    pub positive_copies: u128,
}

impl TokenValues {
    /// Field-wise sum, used for identity records (§7.3).
    pub fn add(&self, o: &TokenValues) -> Result<TokenValues, String> {
        Ok(TokenValues {
            balance: self.balance.checked_add(o.balance).ok_or("balance overflows u128")?,
            raw: self.raw.checked_add(o.raw).ok_or("raw overflows u128")?,
            base: self.base.checked_add(o.base).ok_or("base overflows u128")?,
            positive_copies: self
                .positive_copies
                .checked_add(o.positive_copies)
                .ok_or("positive_copies overflows u128")?,
        })
    }
}

/// §7.2 for one non-empty stack of an eligible token with rate `rate_c`.
pub fn token_values(stack: &Stack, t: u64, reg: &Registry, rate_c: u128) -> Result<TokenValues, String> {
    let mut v = TokenValues::default();
    for &(a, n) in stack.runs() {
        let d = whole_days(t, a, reg.day_s.into())? as u128;
        v.balance = v.balance.checked_add(n).ok_or("balance overflows u128")?;
        if d > 0 {
            v.raw = d.checked_mul(n).and_then(|x| v.raw.checked_add(x)).ok_or("raw overflows u128")?;
            v.positive_copies = v.positive_copies.checked_add(n).ok_or("positive_copies overflows u128")?;
        }
    }
    v.base = arith::base(rate_c, v.raw);
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bignum::U256;
    use crate::types::{Collection, DEAD};

    fn addr(b: u8) -> Address {
        let mut a = [0u8; 20];
        a[19] = b;
        Address(a)
    }

    fn tr(tx_index: u64, log_index: u64, from: Address, to: Address, amount: u128) -> Transfer {
        Transfer {
            block: 7,
            tx_index,
            log_index,
            batch_pos: 0,
            timestamp: 100,
            tx_hash: [0u8; 32],
            collection: Collection::Memes,
            token: U256::from_u128(1),
            from,
            to,
            amount,
        }
    }

    #[test]
    fn net_pairs_address_order() {
        // S2 -> W 3, S1 -> W 2, W -> D2 4, W -> D1 1 in one transaction, logged
        // in the reverse of address order: sources and destinations are
        // still paired in ascending address order.
        let (s1, s2, w, d1, d2) = (addr(0xa1), addr(0xa2), addr(0xee), addr(0xb1), addr(0xb2));
        let m = [tr(0, 0, s2, w, 3), tr(0, 1, s1, w, 2), tr(0, 2, w, d2, 4), tr(0, 3, w, d1, 1)];
        let refs: Vec<&Transfer> = m.iter().collect();
        assert_eq!(net_pairs(&refs).unwrap(), vec![(s1, d1, 1), (s1, d2, 1), (s2, d2, 3)]);
    }

    #[test]
    fn net_pairs_depend_only_on_net() {
        // Every order of a group's transfers, and inserted round trips
        // (X -> W -> X, A -> X -> A, X -> DEAD -> X), give the same pairs.
        let (a, b, c, d, w, x) = (addr(0xa1), addr(0xb2), addr(0xc3), addr(0xd4), addr(0xee), addr(0x5e));
        let base = vec![tr(0, 0, c, b, 1), tr(0, 1, a, b, 2), tr(0, 2, a, d, 1)];
        let want = vec![(a, b, 3), (c, d, 1)];
        let refs: Vec<&Transfer> = base.iter().collect();
        assert_eq!(net_pairs(&refs).unwrap(), want);
        let inserts = [
            vec![tr(0, 9, x, w, 1), tr(0, 9, w, x, 1)],
            vec![tr(0, 9, a, x, 1), tr(0, 9, x, a, 1)],
            vec![tr(0, 9, x, DEAD, 1), tr(0, 9, DEAD, x, 1)],
            vec![tr(0, 9, ZERO, a, 1), tr(0, 9, a, ZERO, 1)],
        ];
        for ins in &inserts {
            for pos in 0..=base.len() {
                let mut m = base.clone();
                for (k, t) in ins.iter().enumerate() {
                    m.insert(pos + k, t.clone());
                }
                for rot in 0..m.len() {
                    let mut r = m.clone();
                    r.rotate_left(rot);
                    let refs: Vec<&Transfer> = r.iter().collect();
                    assert_eq!(net_pairs(&refs).unwrap(), want);
                }
            }
        }
    }

    #[test]
    fn net_pairs_sinks() {
        // A mint passed through R; a sink's sends and receipts cancel.
        let (r, a) = (addr(0xc1), addr(0xa1));
        let m = [tr(0, 0, ZERO, r, 2), tr(0, 1, r, a, 2)];
        let refs: Vec<&Transfer> = m.iter().collect();
        assert_eq!(net_pairs(&refs).unwrap(), vec![(ZERO, a, 2)]);
        let m = [tr(0, 0, ZERO, a, 1), tr(0, 1, a, ZERO, 1), tr(0, 2, DEAD, a, 1), tr(0, 3, a, DEAD, 1)];
        let refs: Vec<&Transfer> = m.iter().collect();
        assert_eq!(net_pairs(&refs).unwrap(), vec![]);
        // A mint burned to DEAD in one transaction: ZERO is the source.
        let m = [tr(0, 0, ZERO, a, 2), tr(0, 1, a, DEAD, 2)];
        let refs: Vec<&Transfer> = m.iter().collect();
        assert_eq!(net_pairs(&refs).unwrap(), vec![(ZERO, DEAD, 2)]);
    }

    #[test]
    fn net_amount_bound() {
        // Two receipts of 2^64 - 1 in one transaction: |net| >= 2^64.
        let a = addr(0xa1);
        let max = u64::MAX as u128;
        let m = [tr(0, 0, DEAD, a, max), tr(0, 1, DEAD, a, max)];
        let refs: Vec<&Transfer> = m.iter().collect();
        assert!(net_pairs(&refs).is_err());
        let m = [tr(0, 0, DEAD, a, max), tr(0, 1, a, DEAD, max), tr(0, 2, DEAD, a, max)];
        let refs: Vec<&Transfer> = m.iter().collect();
        assert_eq!(net_pairs(&refs).unwrap(), vec![(DEAD, a, max)]);
    }

    #[test]
    fn netting_by_transaction_only() {
        // Out and back in one transaction nets to nothing; across two
        // transactions of one block it is replayed as given. Zero-amount
        // and self transfers are kept.
        let (a, c) = (addr(0xa1), addr(0xc3));
        let one = [tr(0, 0, a, c, 1), tr(0, 1, ZERO, a, 0), tr(0, 2, c, a, 1), tr(0, 3, a, a, 1)];
        let refs: Vec<&Transfer> = one.iter().collect();
        let got: Vec<(u64, Address, Address, u128)> =
            net_transactions(&refs).unwrap().iter().map(|t| (t.log_index, t.from, t.to, t.amount)).collect();
        assert_eq!(got, vec![(1, ZERO, a, 0), (3, a, a, 1)]);
        let two = [tr(0, 0, a, c, 1), tr(1, 0, c, a, 1)];
        let refs: Vec<&Transfer> = two.iter().collect();
        assert_eq!(net_transactions(&refs).unwrap(), two.to_vec());
    }

    #[test]
    fn underflow_before_netting() {
        // A holds nothing, sends 1 and gets it back in one transaction:
        // the netted transaction moves nothing, but the input is invalid.
        let (a, w) = (addr(0xa1), addr(0xee));
        let m = [tr(0, 0, a, w, 1), tr(0, 1, w, a, 1)];
        let refs: Vec<&Transfer> = m.iter().collect();
        assert!(check_underflow(&refs, &Registry::v1_0()).is_err());
        assert!(net_transactions(&refs).unwrap().is_empty());
    }

    #[test]
    fn stack_lifo_from_end() {
        let mut s = Stack::default();
        s.push(10, 1);
        s.push(20, 1);
        s.push(5, 1); // an internally moved old copy lands last
        assert_eq!(s.take_last(1), Some(vec![(5, 1)]));
        assert_eq!(s.runs(), &[(10, 1), (20, 1)]);
    }

    #[test]
    fn stack_runs_split_and_merge() {
        let mut s = Stack::default();
        s.push(1, 3);
        s.push(1, 2);
        s.push(2, 4);
        assert_eq!(s.runs(), &[(1, 5), (2, 4)]);
        assert_eq!(s.take_last(6), Some(vec![(1, 2), (2, 4)]));
        assert_eq!(s.runs(), &[(1, 3)]);
        assert_eq!(s.take_last(4), None);
        assert_eq!(s.len(), 3);
    }
}
