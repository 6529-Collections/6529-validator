//! The roster's cap (CHAIN-SPEC 8.1 step 3): P53
//! §6.3's integer water-fill over the admitted accounts as parties, with
//! `capBps` and `capMinParties`, rule version 1's designated groups (D115),
//! D97's split inside a group and D148's exempt parties. A party's id is
//! its account, where P53's is a cid, and a group's is keccak256 of its
//! name, so the water-fill's ties and the units D97's split leaves over go
//! to ascending account. The arithmetic is the protocol crate's
//! (`protocol::cap`), which execution does not depend on.
//!
//! ```text
//! if n < capMinParties:  counted = weight; CAP_INACTIVE
//! else:
//!     E = sum of the exempt parties' weight
//!     order the others by weight descending, ties by id ascending
//!     k = 0
//!     loop:
//!         U  = E + the weights at positions k ..
//!         T  = floor(U x 10,000 / (10,000 - capBps x k))
//!         L  = floor(T x capBps / 10,000)
//!         k2 = how many have weight above L
//!         if k2 <= k: break
//!         k = k2
//!     counted = weight for an exempt party, else min(weight, L)
//! ```

use std::collections::BTreeMap;

use chain_tx::hash::{keccak256, B32};

/// How a group member bears the cut (D97), or that it bears none (D148).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    /// Counts its own weight first (the four 6529 Funds).
    Full,
    /// Shares what is left, pro rata.
    Cut,
    /// Outside the cap (D148): a group whose wallets are all exempt is an
    /// exempt party; elsewhere an exempt wallet's account splits as full.
    Exempt,
}

impl Flag {
    /// 8.1 step 3: an account's flag in its group is the strongest of its
    /// listed wallets' flags, cut over full over exempt.
    fn rank(self) -> u8 {
        match self {
            Flag::Exempt => 0,
            Flag::Full => 1,
            Flag::Cut => 2,
        }
    }
}

/// A designated group: its name, whose keccak256 is its party id, and its
/// listed wallets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub wallets: Vec<([u8; 20], Flag)>,
}

impl Group {
    fn exempt(&self) -> bool {
        !self.wallets.is_empty() && self.wallets.iter().all(|(_, f)| *f == Flag::Exempt)
    }
}

fn addr(s: &str) -> [u8; 20] {
    let b = chain_tx::hash::unhex(s).expect("a pinned address");
    b.try_into().expect("20 bytes")
}

/// Rule version 1's group set, P53 §6.3's table (D115, with D148's exempt
/// network-held accounts, each a group of its own, D150): 6529Research,
/// the 6529 Network Museum, and 6529 Holdings, where the four funds count
/// in full and the rest bear the cut.
pub fn groups_v1() -> Vec<Group> {
    use Flag::{Cut, Exempt, Full};
    let g = |name: &str, list: &[(&str, Flag)]| Group {
        name: name.to_string(),
        wallets: list.iter().map(|(a, f)| (addr(a), *f)).collect(),
    };
    vec![
        g(
            "6529Research",
            &[
                ("0x32b8bce7cf8c6203a841b0d08bde5ae89f0af103", Exempt),
                ("0xc2ce4ccef11a8171f443745cea3bceeaadd750c7", Exempt),
            ],
        ),
        g("6529 Network Museum", &[("0xbecfa2ba5a782d11e1a0e821e8f2e30b6684178c", Exempt)]),
        g(
            "6529 Holdings",
            &[
                ("0x924817154d311bd2de599f3d659d053ab0133e06", Cut),
                ("0xc6400a5584db71e41b0e5dfbdc769b54b91256cd", Cut),
                ("0xb7d6ed1d7038bab3634ee005fa37b925b11e9b13", Cut),
                ("0x6daa633c23615a29471deafae351727867e7dad1", Cut),
                ("0xa094ca13e855c3e926f9069ee140602ace421fe3", Cut),
                ("0xfd22004806a6846ea67ad883356be810f0428793", Cut),
                ("0x8ba68cfe71550efc8988d81d040473709b7f9218", Full),
                ("0xe227d0100de9b44a98acdc5ba1ecb7d12188a290", Full),
                ("0x1cc42f89b5c13d5a4eec2c151d8037b6597d73fc", Full),
                ("0xa743c8c57c425b84cb2ed18c6b9ae3ad21629cb5", Full),
                ("0x1b7844cfae4c823ac6389855d47106a70c84f067", Full),
                ("0xa857556ff13c2b0d8449375c87f35b2a76a869cb", Full),
                ("0x76d078d7e5755b66ff50166863329d27f2566b43", Full),
                ("0xc8ca498e59d61eb5c76f7a513b4712aafe483964", Full),
            ],
        ),
    ]
}

/// The water-fill (above) over `(id, weight, exempt)` parties: each
/// party's counted weight, and whether the cap is inactive (fewer than
/// `min_parties` parties with weight).
pub fn water_fill(parties: &[(B32, u64, bool)], cap_bps: u16, min_parties: u16) -> (BTreeMap<B32, u64>, bool) {
    let n = parties.iter().filter(|p| p.1 > 0).count();
    if n < usize::from(min_parties) {
        return (parties.iter().map(|p| (p.0, p.1)).collect(), true);
    }
    let exempt: u128 = parties.iter().filter(|p| p.2).map(|p| u128::from(p.1)).sum();
    let mut order: Vec<&(B32, u64, bool)> = parties.iter().filter(|p| p.1 > 0 && !p.2).collect();
    order.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let bps = u128::from(cap_bps);
    let mut k = 0usize;
    let level = loop {
        let u = exempt + order[k.min(order.len())..].iter().map(|p| u128::from(p.1)).sum::<u128>();
        let den = 10_000i128 - i128::from(cap_bps) * k as i128;
        let t = if den > 0 { u * 10_000 / den as u128 } else { 1u128 << 127 };
        let l = t * bps / 10_000;
        let k2 = order.iter().filter(|p| u128::from(p.1) > l).count();
        if k2 <= k {
            break l;
        }
        k = k2;
    };
    let level = u64::try_from(level).unwrap_or(u64::MAX);
    (parties.iter().map(|p| (p.0, if p.2 { p.1 } else { p.1.min(level) })).collect(), false)
}

/// `total` split pro rata to `weights` with nothing left over (largest
/// remainders, ties to the earlier position). Every part is 0 when every
/// weight is.
pub fn apportion(total: u64, weights: &[u64]) -> Vec<u64> {
    let sum: u128 = weights.iter().map(|w| u128::from(*w)).sum();
    if sum == 0 {
        return vec![0; weights.len()];
    }
    let t = u128::from(total);
    let mut parts: Vec<u64> = weights.iter().map(|w| (t * u128::from(*w) / sum) as u64).collect();
    let given: u128 = parts.iter().map(|p| u128::from(*p)).sum();
    let left = (t - given) as usize;
    let mut order: Vec<usize> = (0..weights.len()).collect();
    order.sort_by(|&a, &b| (t * u128::from(weights[b]) % sum).cmp(&(t * u128::from(weights[a]) % sum)).then(a.cmp(&b)));
    for &i in order.iter().take(left) {
        parts[i] += 1;
    }
    parts
}

/// D97's split of a group's counted weight among its members `(weight,
/// flag)`: those not `Cut` count their own weight first and the `Cut`
/// members share the rest pro rata; when the first alone pass it, they
/// share it pro rata and the others get nothing.
pub fn split_within_group(counted: u64, members: &[(u64, Flag)]) -> Vec<u64> {
    let first = |f: Flag| f != Flag::Cut;
    let full_w: Vec<u64> = members.iter().map(|m| if first(m.1) { m.0 } else { 0 }).collect();
    let cut_w: Vec<u64> = members.iter().map(|m| if first(m.1) { 0 } else { m.0 }).collect();
    let full: u128 = full_w.iter().map(|w| u128::from(*w)).sum();
    if full <= u128::from(counted) {
        let cut = apportion(counted - full as u64, &cut_w);
        members.iter().zip(cut).map(|(m, c)| if first(m.1) { m.0 } else { c }).collect()
    } else {
        apportion(counted, &full_w)
    }
}

/// 8.1 step 3: the index and flag of the first group, in the set's order,
/// that lists one of `wallets`, its flag the strongest of theirs there.
pub fn account_group(wallets: &[[u8; 20]], groups: &[Group]) -> Option<(usize, Flag)> {
    for (gi, g) in groups.iter().enumerate() {
        let best = wallets
            .iter()
            .filter_map(|w| g.wallets.iter().find(|(a, _)| a == w).map(|(_, f)| *f))
            .max_by_key(|f| f.rank());
        if let Some(f) = best {
            return Some((gi, f));
        }
    }
    None
}

/// Each listed cid's group, an index into the table, and its flag there
/// (`cid_groups`).
pub type CidGroups = BTreeMap<B32, (usize, Flag)>;

/// A listed wallet's cid on the fix's day, of a leaf of at most 16
/// wallets (`cid_groups`).
pub type CidOf<'a, E> = &'a mut dyn FnMut(&[u8; 20]) -> Result<Option<B32>, E>;

/// An account's group and flag from its account and wallets
/// (`cap_accounts_by`).
pub type GroupOf<'a> = &'a dyn Fn(&B32, &[[u8; 20]]) -> Option<(usize, Flag)>;

/// 8.1 step 3's groups by cluster (the draft rules lines
/// 49520-49531, the spec review's H1): each cid of a
/// leaf of at most 16 wallets that one of the table's listed wallets has
/// on the fix's day, `cid_of(wallet)`, mapped to the first group, in the
/// table's order, that lists one of the cid's wallets, and the strongest
/// of the cid's wallets' flags there, cut over full over exempt. A listed
/// wallet with no leaf, or a leaf above 16 wallets, maps nothing. Each
/// distinct listed wallet's leaf is read once, at its first listing in
/// the table's order (the draft rules lines 49525-49527,
/// the reference's `cluster_groups`): a wallet two groups list is one
/// read, and its later listing maps nothing new, its cid already in the
/// earlier group.
pub fn cid_groups<E>(groups: &[Group], cid_of: CidOf<'_, E>) -> Result<CidGroups, E> {
    let mut out = CidGroups::new();
    let mut read: BTreeMap<[u8; 20], Option<B32>> = BTreeMap::new();
    for (gi, g) in groups.iter().enumerate() {
        for (w, f) in &g.wallets {
            let cid = match read.get(w) {
                Some(c) => *c,
                None => {
                    let c = cid_of(w)?;
                    read.insert(*w, c);
                    c
                }
            };
            let Some(cid) = cid else { continue };
            match out.get_mut(&cid) {
                None => {
                    out.insert(cid, (gi, *f));
                }
                Some(at) if at.0 == gi && f.rank() > at.1.rank() => at.1 = *f,
                Some(_) => {}
            }
        }
    }
    Ok(out)
}

/// The distinct wallets the group table lists, whose leaves each fix
/// reads once (`cid_groups`; the draft rules lines
/// 49525-49527 and 49780): a wallet two groups list counts once. 17 in
/// rule version 1's table.
pub fn listed_wallets(groups: &[Group]) -> u64 {
    let distinct: std::collections::BTreeSet<&[u8; 20]> =
        groups.iter().flat_map(|g| g.wallets.iter().map(|(w, _)| w)).collect();
    distinct.len() as u64
}

/// P53 §6.3 over the admitted accounts `(account, weight, wallets)`: each
/// account's counted weight, and whether the cap is inactive. An account in
/// a group counts in its group's party; an exempt group's members count in
/// full, and any other group's split its counted weight by D97, members in
/// ascending account order. Outside the groups an account counts in its
/// party, `party_of(account)` (8.1 step 3: an address account's
/// wallet's cluster, the cid of its leaf, else the account itself); a
/// party of several accounts, or of one whose id is not its own, splits
/// its counted weight as D97 splits a group's, its members all full, the
/// units left over to ascending account. The roster fix passes one
/// address account a cid, the cluster's seat (`roster::cid_seats`), which
/// so counts its party's whole weight.
pub fn cap_accounts(
    accounts: &[(B32, u64, Vec<[u8; 20]>)],
    groups: &[Group],
    cap_bps: u16,
    min_parties: u16,
    party_of: &dyn Fn(&B32) -> B32,
) -> (BTreeMap<B32, u64>, bool) {
    cap_accounts_by(accounts, groups, cap_bps, min_parties, party_of, &|_, w| account_group(w, groups))
}

/// `cap_accounts` with each account's group and flag from `group_of(account,
/// wallets)`, an index into `groups`: the roster fix's, by its cluster
/// (`roster::group_of` the draft rules lines
/// 49523-49531).
pub fn cap_accounts_by(
    accounts: &[(B32, u64, Vec<[u8; 20]>)],
    groups: &[Group],
    cap_bps: u16,
    min_parties: u16,
    party_of: &dyn Fn(&B32) -> B32,
    group_of: GroupOf<'_>,
) -> (BTreeMap<B32, u64>, bool) {
    let mut parties = Vec::new();
    let mut members: BTreeMap<usize, Vec<(B32, u64, Flag)>> = BTreeMap::new();
    let mut clusters: BTreeMap<B32, Vec<(B32, u64)>> = BTreeMap::new();
    for (a, w, wallets) in accounts {
        if *w == 0 {
            continue;
        }
        match group_of(a, wallets) {
            None => clusters.entry(party_of(a)).or_default().push((*a, *w)),
            Some((gi, f)) => members.entry(gi).or_default().push((*a, *w, f)),
        }
    }
    for (pid, list) in clusters.iter_mut() {
        list.sort_by_key(|x| x.0);
        parties.push((*pid, list.iter().map(|m| m.1).sum(), false));
    }
    let mut ids = BTreeMap::new();
    for (gi, list) in members.iter_mut() {
        list.sort_by_key(|x| x.0);
        let g = &groups[*gi];
        let id = keccak256(g.name.as_bytes());
        ids.insert(*gi, (id, g.exempt()));
        parties.push((id, list.iter().map(|m| m.1).sum(), g.exempt()));
    }
    let (counted, inactive) = water_fill(&parties, cap_bps, min_parties);
    let mut out: BTreeMap<B32, u64> = BTreeMap::new();
    for (pid, list) in &clusters {
        if let [(a, _)] = list.as_slice() {
            if a == pid {
                out.insert(*a, counted[pid]);
                continue;
            }
        }
        let parts = split_within_group(counted[pid], &list.iter().map(|m| (m.1, Flag::Full)).collect::<Vec<_>>());
        out.extend(list.iter().zip(parts).map(|(m, c)| (m.0, c)));
    }
    for (gi, list) in &members {
        let (id, exempt) = ids[gi];
        if exempt {
            out.extend(list.iter().map(|m| (m.0, m.1)));
            continue;
        }
        let parts = split_within_group(counted[&id], &list.iter().map(|m| (m.1, m.2)).collect::<Vec<_>>());
        out.extend(list.iter().zip(parts).map(|(m, c)| (m.0, c)));
    }
    (out, inactive)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_passes_and_the_bound() {
        // P53 §6.3's six-pass example: the loop must not stop at five.
        let ws = [578_226_737_650u64, 31_743_144_557, 566_687_291, 7_817_799, 2_006_125, 2_852];
        let parties: Vec<(B32, u64, bool)> = ws.iter().enumerate().map(|(i, w)| ([i as u8; 32], *w, false)).collect();
        let (counted, inactive) = water_fill(&parties, 1_999, 6);
        assert!(!inactive);
        assert_eq!(counted[&[0; 32]], 1_140_229, "the sixth pass's level");
        let total: u128 = counted.values().map(|c| u128::from(*c)).sum();
        for c in counted.values() {
            assert!(u128::from(*c) * 10_000 <= total * 1_999 + 10_000);
        }
    }

    #[test]
    fn fewer_than_six_parties_count_raw() {
        let parties: Vec<(B32, u64, bool)> = (0..5u8).map(|i| ([i; 32], 100 * u64::from(i) + 1, false)).collect();
        let (counted, inactive) = water_fill(&parties, 1_999, 6);
        assert!(inactive);
        assert!(parties.iter().all(|p| counted[&p.0] == p.1));
    }

    #[test]
    fn apportion_and_the_split_leave_nothing() {
        assert_eq!(apportion(10, &[1, 1, 1]), vec![4, 3, 3]);
        assert_eq!(apportion(0, &[0, 0]), vec![0, 0]);
        assert_eq!(split_within_group(100, &[(30, Flag::Full), (50, Flag::Cut), (50, Flag::Cut)]), vec![30, 35, 35]);
        assert_eq!(split_within_group(20, &[(30, Flag::Full), (10, Flag::Full), (50, Flag::Cut)]), vec![15, 5, 0]);
        let g = vec![Group { name: "g".into(), wallets: vec![([1; 20], Flag::Full), ([2; 20], Flag::Cut)] }];
        assert_eq!(account_group(&[[1; 20], [2; 20]], &g), Some((0, Flag::Cut)), "cut over full");
        assert_eq!(account_group(&[[3; 20]], &g), None);
    }
}
