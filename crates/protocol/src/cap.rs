//! The 19.99% cap (D96, D97, D99) as P53 §6.3's integer water-fill, with
//! D115's pinned group wallets, D97's split within a group and D148's
//! exempt network-held accounts.
//!
//! ```text
//! if n < 6:  counted(p) = w_p; CAP_INACTIVE                 (VA6)
//! else:
//!     E = sum of w over the exempt parties                  (D148)
//!     order the other parties by w descending, ties by partyId ascending
//!     k = 0
//!     loop:
//!         U  = E + sum of w over those parties at positions k .. m-1
//!         T  = floor(U * 10000 / (10000 - 1999 k))
//!         L  = floor(T * 1999 / 10000)
//!         k2 = number of those parties with w > L
//!         if k2 <= k: break
//!         k = k2
//!     counted(p) = w_p for an exempt party, else min(w_p, L)
//! ```
//!
//! `partyId` is the cid for an account and `keccak256(name)` for a group.
//!
//! **Exempt parties (D148, P53 §6.3).** 6529Research and the 6529 Network
//! Museum are owned and controlled by the network, so a cap on them would
//! cap the network against itself. Their weight counts in full in W and in
//! every level, and the water-fill caps every other party against a W that
//! includes them: their weight is always in `U` and never capped. They count
//! as parties for the six-party rule (`n` counts every party with weight).
//! They are two separate exempt parties (D150, the owner, 2026-10-31:
//! "research and museum are separate exempt parties for the same reason
//! they are network owned"): each is a designated group of its own, one
//! member flagged exempt, named "6529Research" and "6529 Network Museum",
//! so with both live they count as two parties toward six. With `E = 0`
//! the loop is the one above without exempt parties. The bound is
//! unchanged: a capped party counts `L <= 0.1999 (kL + U)`, the counted
//! total, exempt weight included. And at most five parties are capped:
//! the parties at positions `k ..` with `w > L` weigh less than `U`, so
//! there are fewer than `U / L = (10000 - 1999 k) / 1999` of them.
//!
//! **Passes.** At most five parties are capped, since `10000 - 1999 k`
//! must stay positive. `k` only grows, and a pass that does not raise it
//! ends the loop, so the loop ends by its sixth pass, not its fifth (P53
//! §6.3). Six passes happen: weights 578,226,737,650, 31,743,144,557,
//! 566,687,291, 7,817,799, 2,006,125 and 2,852 run passes with `k` = 0,
//! 1, 2, 3, 4 and 5 and stop on the sixth. The loop here has no pass
//! bound; one cut at five passes would keep the fifth pass's level,
//! 2,003,964 instead of 1,140,229, and the five capped parties would hold
//! more than 19.99% of the counted total.
//!
//! **One floor or two.** `floor(floor(U * 10000 / Q) * 1999 / 10000)`
//! equals `floor(1999 U / Q)` with `Q = 10000 - 1999 k`, for every `U` and
//! every `k <= 5` (P53 §6.3, proved in the network's Lean model,
//! the independent cap model). The code computes the two floors of the
//! pseudocode.
//!
//! **Parties are live accounts** (P53 §6.2, §6.3). Every account passed to
//! [`cap_accounts`] must be live for the cycle, which includes having a key
//! still valid after the no-pool rule (§5.3): `roster::build_roster_within`
//! leaves out the others. Such an account would have no slice to carry its
//! counted weight to W, so W would fall short of the counted total and
//! another party could exceed 19.99% of W. Example: seven accounts of 100,
//! two of them sharing their only keyId. Counting all seven, the level is
//! `floor(700 * 0.1999) = 139`, which caps no one, but W is 500 and each
//! of the other five holds 20%. Without the two, five parties remain and
//! the cycle is `CAP_INACTIVE`, which says so.
//!
//! **The bound holds on W exactly.** §6.3's proof shows a capped party
//! counts at most 19.99% of `kL + U`, the total counted weight. W is that
//! total only if nothing is lost on the way to the slices, so both divisions
//! after the cap apportion by largest remainder ([`apportion`]) instead of
//! flooring: D97's split within a group hands out the group's whole counted
//! weight, and the slices of an account (`roster::build_roster`) add up to
//! its whole counted weight. Every party's share of W is then its share of
//! the counted total, and no party but an exempt one has more than 19.99% of
//! W. (With floors, the dropped remainders shrink W and a capped party can
//! exceed the bound by a few units.)

use keys::provisional::{BelowMinParties, BELOW_MIN_PARTIES, BPS, CAP_BPS, CAP_MIN_PARTIES};
use keys::{keccak256, Address, B32};
use std::collections::BTreeMap;

/// One party of the water-fill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Party {
    pub id: B32,
    pub weight: u64,
    /// Outside the cap (D148): counted in full, never capped, a party for
    /// the six-party rule.
    pub exempt: bool,
}

impl Party {
    /// A party the cap applies to.
    pub fn new(id: B32, weight: u64) -> Self {
        Party { id, weight, exempt: false }
    }

    /// A party outside the cap (D148).
    pub fn exempt(id: B32, weight: u64) -> Self {
        Party { id, weight, exempt: true }
    }
}

/// The water-fill's result, in the input's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaterFill {
    pub counted: Vec<u64>,
    /// Parties with positive weight.
    pub parties: usize,
    /// The level `L` every capped party counts at, when the cap is active.
    pub level: Option<u64>,
    /// How many parties are capped (`k`).
    pub capped: usize,
    /// Fewer than [`CAP_MIN_PARTIES`] parties: raw weight counts.
    pub cap_inactive: bool,
}

/// P53 §6.3's water-fill, with D148's exempt parties.
pub fn water_fill(parties: &[Party]) -> WaterFill {
    let raw: Vec<u64> = parties.iter().map(|p| p.weight).collect();
    // Exempt parties count toward six (P53 §6.3, D148).
    let n = parties.iter().filter(|p| p.weight > 0).count();
    if n < CAP_MIN_PARTIES {
        return match BELOW_MIN_PARTIES {
            BelowMinParties::RawCapInactive => {
                WaterFill { counted: raw, parties: n, level: None, capped: 0, cap_inactive: true }
            }
        };
    }
    // E: always in U, never capped.
    let exempt: u128 = parties.iter().filter(|p| p.exempt).map(|p| p.weight as u128).sum();
    let mut order: Vec<usize> = (0..parties.len()).filter(|&i| parties[i].weight > 0 && !parties[i].exempt).collect();
    order.sort_by(|&a, &b| parties[b].weight.cmp(&parties[a].weight).then(parties[a].id.cmp(&parties[b].id)));
    let mut k = 0usize;
    let level = loop {
        let u: u128 = exempt + order[k..].iter().map(|&i| parties[i].weight as u128).sum::<u128>();
        let denom = BPS as i128 - (CAP_BPS as i128) * k as i128;
        // With 19.99% at most five parties are capped (k <= 5), so this
        // stays positive; the guard keeps a different cap from dividing by
        // zero. `k` only grows and a pass that does not raise it breaks, so
        // the loop ends by its sixth pass: it must not be cut at five (P53
        // §6.3; see the module documentation). With exempt weight every
        // capped party can be one of the others (`k2 = m`); the next pass
        // then finds no more and ends.
        let t = if denom > 0 { u * BPS as u128 / denom as u128 } else { u128::MAX / BPS as u128 };
        let l = t * CAP_BPS as u128 / BPS as u128;
        let k2 = order.iter().filter(|&&i| parties[i].weight as u128 > l).count();
        if k2 <= k {
            break l;
        }
        k = k2;
    };
    let level = u64::try_from(level).unwrap_or(u64::MAX);
    let counted = parties.iter().map(|p| if p.exempt { p.weight } else { p.weight.min(level) }).collect();
    WaterFill { counted, parties: n, level: Some(level), capped: k, cap_inactive: false }
}

/// How a group member bears the cut (D97), or that it bears none (D148).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemberFlag {
    /// Counts its own weight first (the four 6529 Funds).
    Full,
    /// Shares what is left, pro rata.
    Cut,
    /// Outside the cap (D148): the network-held accounts, 6529Research and
    /// the 6529 Network Museum, each a group of its own (D150). A group whose
    /// every wallet is exempt is an exempt party; its members count their
    /// own weight.
    Exempt,
}

/// A designated group: a name (for its partyId) and pinned wallets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupDef {
    pub name: &'static str,
    /// Every listed wallet with its member's flag.
    pub wallets: Vec<(Address, MemberFlag)>,
}

impl GroupDef {
    /// `partyId = keccak256(name)`.
    pub fn party_id(&self) -> B32 {
        keccak256(self.name.as_bytes())
    }

    /// Whether the group is outside the cap (D148): every listed wallet is
    /// [`MemberFlag::Exempt`].
    pub fn is_exempt(&self) -> bool {
        !self.wallets.is_empty() && self.wallets.iter().all(|(_, f)| *f == MemberFlag::Exempt)
    }
}

/// A versioned parameter set of designated groups (P53 §6.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSet {
    pub version: u32,
    pub groups: Vec<GroupDef>,
}

fn addr(s: &str) -> Address {
    Address(keys::hex::decode_fixed::<20>(s).expect("pinned address"))
}

/// D115's member wallets, rows in the order of P53 §6.3's table. The two
/// network-held accounts (D95) are outside the cap (D148, which supersedes
/// D95's cut), each a designated group and an exempt party of its own
/// (D150): 6529Research and the 6529 Network Museum. In 6529 Holdings (D96,
/// D97) the four funds count in full and the rest bear the cut. 6529Research
/// is never grouped with 6529 Holdings (D99).
const D115_RESEARCH: &[(&str, MemberFlag)] = &[
    // Row 1 (research.6529.eth), two wallets.
    ("0x32b8bce7cf8c6203a841b0d08bde5ae89f0af103", MemberFlag::Exempt),
    ("0xc2ce4ccef11a8171f443745cea3bceeaadd750c7", MemberFlag::Exempt),
];

const D115_NETWORK_MUSEUM: &[(&str, MemberFlag)] = &[
    // Row 2 (networkmuseum.6529.eth).
    ("0xbecfa2ba5a782d11e1a0e821e8f2e30b6684178c", MemberFlag::Exempt),
];

/// The designated groups' names: `partyId = keccak256(name)` (P53 §6.3,
/// D150).
pub const GROUP_RESEARCH: &str = "6529Research";
pub const GROUP_NETWORK_MUSEUM: &str = "6529 Network Museum";
pub const GROUP_HOLDINGS: &str = "6529 Holdings";

const D115_HOLDINGS: &[(&str, MemberFlag)] = &[
    // Row 3, two wallets.
    ("0x924817154d311bd2de599f3d659d053ab0133e06", MemberFlag::Cut),
    ("0xc6400a5584db71e41b0e5dfbdc769b54b91256cd", MemberFlag::Cut),
    // Row 4.
    ("0xb7d6ed1d7038bab3634ee005fa37b925b11e9b13", MemberFlag::Cut),
    // Row 5, three wallets.
    ("0x6daa633c23615a29471deafae351727867e7dad1", MemberFlag::Cut),
    ("0xa094ca13e855c3e926f9069ee140602ace421fe3", MemberFlag::Cut),
    ("0xfd22004806a6846ea67ad883356be810f0428793", MemberFlag::Cut),
    // Rows 6-9, the funds, two wallets each.
    ("0x8ba68cfe71550efc8988d81d040473709b7f9218", MemberFlag::Full),
    ("0xe227d0100de9b44a98acdc5ba1ecb7d12188a290", MemberFlag::Full),
    ("0x1cc42f89b5c13d5a4eec2c151d8037b6597d73fc", MemberFlag::Full),
    ("0xa743c8c57c425b84cb2ed18c6b9ae3ad21629cb5", MemberFlag::Full),
    ("0x1b7844cfae4c823ac6389855d47106a70c84f067", MemberFlag::Full),
    ("0xa857556ff13c2b0d8449375c87f35b2a76a869cb", MemberFlag::Full),
    ("0x76d078d7e5755b66ff50166863329d27f2566b43", MemberFlag::Full),
    ("0xc8ca498e59d61eb5c76f7a513b4712aafe483964", MemberFlag::Full),
];

impl GroupSet {
    /// D115 (2026-10-14), with the two network-held accounts exempt (D148)
    /// and each a group of its own (D150, both 2026-10-31): parameter
    /// version 1, the first release's.
    pub fn d115() -> Self {
        let build = |name, list: &[(&str, MemberFlag)]| GroupDef {
            name,
            wallets: list.iter().map(|(a, f)| (addr(a), *f)).collect(),
        };
        GroupSet {
            version: 1,
            groups: vec![
                build(GROUP_RESEARCH, D115_RESEARCH),
                build(GROUP_NETWORK_MUSEUM, D115_NETWORK_MUSEUM),
                build(GROUP_HOLDINGS, D115_HOLDINGS),
            ],
        }
    }

    /// No groups (for tests and other networks).
    pub fn none() -> Self {
        GroupSet { version: 0, groups: Vec::new() }
    }

    /// The group an identity belongs to, and its flag: an identity belongs if
    /// any of its wallets is listed (D115). An identity listed in two groups
    /// takes the first in the set's order; it is `Full` only if every listed
    /// wallet of it in that group is `Full`. (In D115's set every wallet of
    /// the two network-held groups is `Exempt`, and no other is.)
    pub fn group_of(&self, wallets: &[Address]) -> Option<(usize, MemberFlag)> {
        for (gi, g) in self.groups.iter().enumerate() {
            let flags: Vec<MemberFlag> =
                wallets.iter().filter_map(|w| g.wallets.iter().find(|(a, _)| a == w).map(|(_, f)| *f)).collect();
            if let Some(&worst) = flags.iter().max() {
                return Some((gi, worst));
            }
        }
        None
    }
}

/// Divide `total` pro rata to `weights` with no remainder (Hamilton's
/// largest-remainder method): each part is `floor(total * w / sum)`, and the
/// units left over go one each to the parts with the largest remainders,
/// ties to the earlier position. The parts add up to `total` whenever some
/// weight is positive; with every weight zero, every part is zero.
pub fn apportion(total: u64, weights: &[u64]) -> Vec<u64> {
    let sum: u128 = weights.iter().map(|&w| w as u128).sum();
    if sum == 0 {
        return vec![0; weights.len()];
    }
    let t = total as u128;
    let mut parts: Vec<u64> = weights.iter().map(|&w| (t * w as u128 / sum) as u64).collect();
    let given: u128 = parts.iter().map(|&p| p as u128).sum();
    let left = (t - given) as usize;
    let mut order: Vec<usize> = (0..weights.len()).collect();
    // Largest remainder first, then the earlier position.
    order.sort_by(|&a, &b| (t * weights[b] as u128 % sum).cmp(&(t * weights[a] as u128 % sum)).then(a.cmp(&b)));
    for &i in order.iter().take(left) {
        parts[i] += 1;
    }
    parts
}

/// D97's split of a group's counted weight `g_counted` among its live
/// members `(weight, flag)`, in the order given (callers pass ascending cid,
/// which breaks ties): `full` members count their own weight and the `cut`
/// members share the rest pro rata; if the `full` members alone exceed
/// `g_counted`, they share it pro rata and the `cut` members get nothing.
/// Shares are apportioned by largest remainder, so the members' parts add up
/// to `g_counted` (or to the members' whole weight, when that is less).
///
/// An `Exempt` member of a group that is not exempt as a whole (no such
/// group in D115's set) counts as `full`. An exempt group is never split:
/// [`cap_accounts`] counts each of its members in full.
pub fn split_within_group(g_counted: u64, members: &[(u64, MemberFlag)]) -> Vec<u64> {
    let first = |f: MemberFlag| f != MemberFlag::Cut;
    let full_w: Vec<u64> = members.iter().map(|m| if first(m.1) { m.0 } else { 0 }).collect();
    let cut_w: Vec<u64> = members.iter().map(|m| if first(m.1) { 0 } else { m.0 }).collect();
    let full: u128 = full_w.iter().map(|&w| w as u128).sum();
    if full <= g_counted as u128 {
        let cut = apportion(g_counted - full as u64, &cut_w);
        members.iter().zip(cut).map(|(m, c)| if first(m.1) { m.0 } else { c }).collect()
    } else {
        apportion(g_counted, &full_w)
    }
}

/// The cap applied to accounts, with groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapResult {
    /// Counted weight per cid.
    pub counted: BTreeMap<B32, u64>,
    pub parties: usize,
    pub level: Option<u64>,
    pub cap_inactive: bool,
}

/// Apply the cap to live accounts `(cid, weight, wallets)` (P53 §6.3).
///
/// Every account must be live for the cycle (P53 §6.2): among other
/// things, its resolved grant keeps a key valid after the no-pool rule, so
/// its counted weight reaches W through slices (§6.4). An account without
/// one is not a party, and a group is a party only through such members
/// (module documentation). The roster builder passes only those.
///
/// A group is one party (P53 §6.3). An exempt group (D148) is one exempt
/// party: its weight counts in full and every member keeps its own. D115's
/// set has two, one per network-held account (D150).
pub fn cap_accounts(accounts: &[(B32, u64, Vec<Address>)], groups: &GroupSet) -> CapResult {
    let mut parties: Vec<Party> = Vec::new();
    let mut solo: Vec<(usize, B32)> = Vec::new();
    let mut members: BTreeMap<usize, Vec<(B32, u64, MemberFlag)>> = BTreeMap::new();
    for (cid, w, wallets) in accounts {
        if *w == 0 {
            continue;
        }
        match groups.group_of(wallets) {
            Some((g, flag)) => members.entry(g).or_default().push((*cid, *w, flag)),
            None => {
                solo.push((parties.len(), *cid));
                parties.push(Party::new(*cid, *w));
            }
        }
    }
    let mut group_party = Vec::new();
    for (g, list) in members.iter_mut() {
        // Ascending cid breaks the split's ties.
        list.sort_by_key(|m| m.0);
        group_party.push((parties.len(), *g));
        let total = list.iter().map(|m| m.1).fold(0u64, u64::saturating_add);
        let def = &groups.groups[*g];
        parties.push(Party { id: def.party_id(), weight: total, exempt: def.is_exempt() });
    }
    let wf = water_fill(&parties);
    let mut counted = BTreeMap::new();
    for (i, cid) in solo {
        counted.insert(cid, wf.counted[i]);
    }
    for (i, g) in group_party {
        let list = &members[&g];
        if parties[i].exempt {
            for m in list {
                counted.insert(m.0, m.1);
            }
            continue;
        }
        let split = split_within_group(wf.counted[i], &list.iter().map(|m| (m.1, m.2)).collect::<Vec<_>>());
        for (m, v) in list.iter().zip(split) {
            counted.insert(m.0, v);
        }
    }
    CapResult { counted, parties: wf.parties, level: wf.level, cap_inactive: wf.cap_inactive }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn party(i: u8, w: u64) -> Party {
        Party::new([i; 32], w)
    }

    #[test]
    fn an_exempt_party_counts_in_full_and_toward_six() {
        // D148: four parties and an exempt one are five: inactive.
        let mut p: Vec<Party> = (1..=4).map(|i| party(i, 100)).collect();
        p.push(Party::exempt([9; 32], 10_000));
        assert!(water_fill(&p).cap_inactive);
        // A fifth party makes six: the cap is active, the exempt party is
        // never capped. U = 10,500, L = floor(10,500 * 0.1999) = 2,098.
        p.push(party(5, 100));
        let wf = water_fill(&p);
        assert!(!wf.cap_inactive);
        assert_eq!((wf.parties, wf.level, wf.capped), (6, Some(2_098), 0));
        assert_eq!(wf.counted, vec![100, 100, 100, 100, 10_000, 100]);
    }

    #[test]
    fn others_are_capped_against_a_total_that_includes_the_exempt_weight() {
        // An exempt 1,000, a whale of 10,000 and four of 100. Pass k = 0: U =
        // 11,400, L = 2,278, the whale is above. Pass k = 1: U = 1,000 + 400,
        // T = floor(1,400 * 10,000 / 8,001) = 1,749, L = floor(1,749 *
        // 0.1999) = 349.
        let mut p = vec![Party::exempt([0; 32], 1_000), party(1, 10_000)];
        p.extend((2..=5).map(|i| party(i, 100)));
        let wf = water_fill(&p);
        assert_eq!((wf.level, wf.capped), (Some(349), 1));
        assert_eq!(wf.counted, vec![1_000, 349, 100, 100, 100, 100]);
        let total: u64 = wf.counted.iter().sum();
        assert!(wf.counted[1] * BPS <= CAP_BPS * total);
        // Not exempt, the same 1,000 would be capped with the whale.
        p[0] = party(0, 1_000);
        let capped = water_fill(&p);
        assert_eq!(capped.capped, 2);
        assert!(capped.counted[0] < 1_000);
    }

    #[test]
    fn every_other_party_can_be_capped() {
        // An exempt 1 and five of 1,000,000: the first pass caps all five at
        // 999,500 (each above 19.99% of that counted total). The loop
        // goes on: k = 5, U = 1, T = floor(10,000 / 5) = 2,000, L = 399, and
        // 399 of 1,996 is within 19.99%.
        let mut p = vec![Party::exempt([0; 32], 1)];
        p.extend((1..=5).map(|i| party(i, 1_000_000)));
        let wf = water_fill(&p);
        assert_eq!((wf.level, wf.capped), (Some(399), 5));
        let total: u64 = wf.counted.iter().sum();
        assert_eq!(total, 1 + 5 * 399);
        assert!(399 * BPS <= CAP_BPS * total);
    }

    #[test]
    fn below_six_parties_is_raw_and_inactive() {
        let p: Vec<Party> = (1..=5).map(|i| party(i, 1000 * i as u64)).collect();
        let wf = water_fill(&p);
        assert!(wf.cap_inactive);
        assert_eq!(wf.counted, vec![1000, 2000, 3000, 4000, 5000]);
        // Zero-weight parties do not count toward six.
        let mut p6 = p.clone();
        p6.push(party(9, 0));
        assert!(water_fill(&p6).cap_inactive);
    }

    #[test]
    fn one_whale_among_equals() {
        // A whale with 10,000 and five parties with 100 each.
        let mut p = vec![party(0, 10_000)];
        p.extend((1..=5).map(|i| party(i, 100)));
        let wf = water_fill(&p);
        assert!(!wf.cap_inactive);
        assert_eq!(wf.capped, 1);
        let total: u64 = wf.counted.iter().sum();
        assert!(wf.counted[0] * BPS <= CAP_BPS * total);
        // U = 500, T = floor(500 * 10000 / 8001) = 624, L = floor(624 * 0.1999) = 124.
        assert_eq!(wf.level, Some(124));
        assert_eq!(wf.counted[0], 124);
    }

    #[test]
    fn within_group_split() {
        // Funds fit: they count in full; the rest is shared pro rata, the
        // remainder unit to the largest fraction (46.67 before 23.33).
        assert_eq!(
            split_within_group(100, &[(30, MemberFlag::Full), (60, MemberFlag::Cut), (30, MemberFlag::Cut)]),
            vec![30, 47, 23]
        );
        // Funds alone exceed the group's counted weight: cut pro rata too.
        assert_eq!(
            split_within_group(50, &[(60, MemberFlag::Full), (40, MemberFlag::Full), (10, MemberFlag::Cut)]),
            vec![30, 20, 0]
        );
        // Uncapped: everyone keeps their weight.
        assert_eq!(split_within_group(90, &[(30, MemberFlag::Full), (60, MemberFlag::Cut)]), vec![30, 60]);
        // All bear the cut: 7.5 and 2.5, a tie on the remainder goes to the
        // earlier member (ascending cid).
        assert_eq!(split_within_group(10, &[(30, MemberFlag::Cut), (10, MemberFlag::Cut)]), vec![8, 2]);
        // An exempt member of a group that is not exempt counts first, as a
        // full one does.
        assert_eq!(split_within_group(50, &[(20, MemberFlag::Exempt), (60, MemberFlag::Cut)]), vec![20, 30]);
    }

    #[test]
    fn apportion_hands_out_the_whole_total() {
        assert_eq!(apportion(10, &[1, 1, 1]), vec![4, 3, 3]);
        assert_eq!(apportion(1000, &[1, 1, 1]), vec![334, 333, 333]);
        assert_eq!(apportion(10, &[7_000, 3_000]), vec![7, 3]);
        assert_eq!(apportion(1, &[1; 16]).iter().sum::<u64>(), 1);
        assert_eq!(apportion(5, &[0, 0]), vec![0, 0]);
        assert_eq!(apportion(5, &[0, 3]), vec![0, 5]);
        assert_eq!(apportion(u64::MAX, &[u64::MAX, 1]).iter().map(|&x| x as u128).sum::<u128>(), u64::MAX as u128);
        // Largest remainder first: 2.9 gets the unit before 2.1.
        assert_eq!(apportion(5, &[29, 21]), vec![3, 2]);
    }

    #[test]
    fn d115_membership() {
        let g = GroupSet::d115();
        let names: Vec<&str> = g.groups.iter().map(|x| x.name).collect();
        assert_eq!(names, vec!["6529Research", "6529 Network Museum", "6529 Holdings"]);
        let sizes: Vec<usize> = g.groups.iter().map(|x| x.wallets.len()).collect();
        assert_eq!(sizes, vec![2, 1, 14]);
        let fund = addr("0x76d078d7e5755b66ff50166863329d27f2566b43");
        let tx3 = addr("0xb7d6ed1d7038bab3634ee005fa37b925b11e9b13");
        let research = addr("0xc2ce4ccef11a8171f443745cea3bceeaadd750c7");
        let network_museum = addr("0xbecfa2ba5a782d11e1a0e821e8f2e30b6684178c");
        let other = Address([7; 20]);
        assert_eq!(g.group_of(&[other, fund]), Some((2, MemberFlag::Full)));
        assert_eq!(g.group_of(&[tx3]), Some((2, MemberFlag::Cut)));
        assert_eq!(g.group_of(&[fund, tx3]), Some((2, MemberFlag::Cut)));
        assert_eq!(g.group_of(&[research]), Some((0, MemberFlag::Exempt)));
        assert_eq!(g.group_of(&[network_museum]), Some((1, MemberFlag::Exempt)));
        assert_eq!(g.group_of(&[other]), None);
        // partyId = keccak256 of the pinned name (P53 §6.3, D150).
        for x in &g.groups {
            assert_eq!(x.party_id(), keccak256(x.name.as_bytes()));
        }
        let ids: std::collections::BTreeSet<B32> = g.groups.iter().map(GroupDef::party_id).collect();
        assert_eq!(ids.len(), 3);
        // D148, D150: each network-held account is an exempt group of its
        // own; 6529 Holdings is not exempt.
        assert!(g.groups[0].is_exempt() && g.groups[1].is_exempt());
        assert!(!g.groups[2].is_exempt());
    }

    /// D150: 6529Research and the 6529 Network Museum are two exempt
    /// parties. Four ordinary live accounts and both network-held accounts
    /// are six parties, so the cap is active; when the two were one group
    /// they were five, and the cycle was CAP_INACTIVE.
    #[test]
    fn the_two_network_held_accounts_are_two_parties_toward_six() {
        let g = GroupSet::d115();
        let research = (
            [0xa1; 32],
            5_000,
            vec![
                addr("0x32b8bce7cf8c6203a841b0d08bde5ae89f0af103"),
                addr("0xc2ce4ccef11a8171f443745cea3bceeaadd750c7"),
            ],
        );
        let museum = ([0xa2; 32], 3_000, vec![addr("0xbecfa2ba5a782d11e1a0e821e8f2e30b6684178c")]);
        let mut accounts: Vec<(B32, u64, Vec<Address>)> =
            (1..=4u8).map(|i| ([i; 32], 1_000 * u64::from(i), vec![Address([i; 20])])).collect();
        accounts.push(research.clone());
        accounts.push(museum.clone());
        let r = cap_accounts(&accounts, &g);
        assert_eq!(r.parties, 6);
        assert!(!r.cap_inactive);
        // Both count in full; U = 18,000, L = floor(18,000 * 0.1999) = 3,598
        // caps account 4 (4,000) and the next pass settles below it.
        assert_eq!((r.counted[&research.0], r.counted[&museum.0]), (5_000, 3_000));
        assert!(r.counted[&[4; 32]] < 4_000);
        // The old rule, one group for both: five parties, CAP_INACTIVE.
        let mut old = g.clone();
        let mut both = old.groups[0].wallets.clone();
        both.extend(old.groups[1].wallets.clone());
        old.groups = vec![GroupDef { name: "network-held", wallets: both }, old.groups[2].clone()];
        let r_old = cap_accounts(&accounts, &old);
        assert_eq!(r_old.parties, 5);
        assert!(r_old.cap_inactive);
        // Either one alone with the four is five parties: inactive.
        assert!(cap_accounts(&accounts[..5], &g).cap_inactive);
    }
}
