//! Roster_N at its limits (P53 §6.2-§6.5, §7.1): the 19.99% bound on W as
//! built, an account whose keys are all pooled is not live, admission when
//! more keys qualify than a Roster object holds, and a certificate that
//! lists more excluded accounts than fit.

mod common;

use common::{bls, grant, header, vote_sig, wallet, Rng};
use keys::bls::PublicKey;
use keys::digests::SourceClass;
use keys::provisional::{BPS, CAP_BPS};
use keys::{keccak256, Address, B32};
use protocol::cap::{water_fill, GroupSet, Party};
use protocol::ce::TopLevel;
use protocol::certificate::{assemble, held_roots, verify_with_local_roster, CertContext};
use protocol::exclusion::ExclusionBook;
use protocol::grants::{resolve_cycle, validate_grant, GrantBook, Resolved, ResolvedAccount, ResolvedKey};
use protocol::lease::LeaseBook;
use protocol::messages::{cycle_root, Roster, Vote};
use protocol::roster::{build_roster, build_roster_within, RosterInputs};
use protocol::schema::{CERT_EXCLUDED_MAX, ROSTER_ENTRIES_MAX};
use protocol::votes::{validate_vote, VoteSet};
use protocol::window::Window;
use std::collections::BTreeMap;

const DAY: u32 = 20_800;

/// `n` distinct valid public keys.
fn pubkeys(n: usize) -> Vec<PublicKey> {
    (0..n as u64).map(|i| keys::bls::SecretKey::from_ikm(&keccak256(&i.to_be_bytes())).unwrap().public_key()).collect()
}

/// One account: cid, TDH(N-1), wallets, keys with their shares.
type Account = (B32, u64, Vec<Address>, Vec<(PublicKey, u16)>);

/// A world of accounts built directly, without grants. Every account is
/// live.
struct World {
    tdh: BTreeMap<B32, u64>,
    wallets: BTreeMap<B32, Vec<Address>>,
    resolved: Resolved,
    lease: LeaseBook,
}

fn world(accounts: Vec<Account>) -> World {
    let mut w = World {
        tdh: BTreeMap::new(),
        wallets: BTreeMap::new(),
        resolved: Resolved { cycle_day: DAY, cutoff_number: 1, ..Resolved::default() },
        lease: LeaseBook::new(),
    };
    for (cid, tdh, wallets, keys) in accounts {
        let keys: Vec<ResolvedKey> =
            keys.into_iter().map(|(pubkey, share)| ResolvedKey { key_id: pubkey.key_id(), pubkey, share }).collect();
        for k in &keys {
            w.resolved.by_key.insert(k.key_id, cid);
        }
        w.resolved.accounts.insert(
            cid,
            ResolvedAccount {
                cid,
                wallet: wallets[0],
                grant_hash: keccak256(&cid),
                share_sum: keys.iter().map(|k| k.share as u64).sum(),
                keys,
                wallets: wallets.clone(),
            },
        );
        w.tdh.insert(cid, tdh);
        w.wallets.insert(cid, wallets);
        w.lease.record(cid, DAY);
    }
    w
}

fn inputs<'a>(w: &'a World, ex: &'a ExclusionBook, groups: &'a GroupSet) -> RosterInputs<'a> {
    RosterInputs {
        cycle_day: DAY,
        weight_basis: [5; 32],
        identity_tdh: &w.tdh,
        identity_wallets: &w.wallets,
        resolved: &w.resolved,
        lease: &w.lease,
        exclusions: ex,
        groups,
    }
}

/// The bound as built: on the roster's own W, every party (a group, or an
/// account outside groups) but the exempt network-held groups (D148, D150) holds at
/// most 19.99%, with D115's groups and accounts of 1 to 16 keys with random
/// shares.
#[test]
fn built_rosters_keep_every_party_within_the_cap() {
    let g = GroupSet::d115();
    let a = |s: &str| Address(keys::hex::decode_fixed::<20>(s).unwrap());
    let group_wallets = [
        a("0x924817154d311bd2de599f3d659d053ab0133e06"),
        a("0x6daa633c23615a29471deafae351727867e7dad1"),
        a("0xb7d6ed1d7038bab3634ee005fa37b925b11e9b13"),
        a("0x8ba68cfe71550efc8988d81d040473709b7f9218"),
        a("0x32b8bce7cf8c6203a841b0d08bde5ae89f0af103"),
    ];
    let pool = pubkeys(16 * 14);
    let mut rng = Rng(53);
    let ex = ExclusionBook::new();
    for round in 0..300 {
        let mut accounts = Vec::new();
        let mut next_key = 0;
        let n = 9 + rng.below(5) as usize;
        for i in 0..n {
            let wallet = if i < group_wallets.len() { group_wallets[i] } else { Address([i as u8; 20]) };
            let nk = 1 + rng.below(16) as usize;
            let keys: Vec<(PublicKey, u16)> =
                (0..nk).map(|j| (pool[next_key + j], 1 + rng.below(10_000) as u16)).collect();
            next_key += nk;
            let tdh = if i == n - 1 { 1 + rng.below(100_000) } else { 1 + rng.below(5_000) };
            accounts.push(([i as u8 + 1; 32], tdh, vec![wallet], keys));
        }
        let w = world(accounts);
        let b = build_roster(&inputs(&w, &ex, &g)).unwrap();
        // W is the counted total: nothing is lost to rounding.
        assert_eq!(b.w, b.counted.values().sum::<u64>(), "round {}", round);
        if b.cap_inactive {
            continue;
        }
        let mut party_w: BTreeMap<Option<usize>, u64> = BTreeMap::new();
        let mut solo_w: BTreeMap<B32, u64> = BTreeMap::new();
        for e in &b.roster.entries {
            match g.group_of(&w.wallets[&e.cid]) {
                Some((gi, _)) => *party_w.entry(Some(gi)).or_default() += e.weight,
                None => *solo_w.entry(e.cid).or_default() += e.weight,
            }
        }
        // The network-held groups (groups 0 and 1) are outside the cap (D148,
        // D150).
        let capped = party_w.iter().filter(|(gi, _)| gi.is_none_or(|i| !g.groups[i].is_exempt())).map(|(_, w)| w);
        for (p, wp) in capped.chain(solo_w.values()).enumerate() {
            assert!(*wp as u128 * BPS as u128 <= CAP_BPS as u128 * b.w as u128, "round {} party {}", round, p);
        }
    }
}

/// P53 §6.2: live for N needs a key still valid after
/// the no-pool rule. Seven accounts of TDH 100, two of them sharing their
/// only keyId, resolved from real grants: the two keep no key, so they are
/// not live, five parties remain and the cycle is `CAP_INACTIVE`, with W =
/// 500 = the counted total. Had the water-fill counted all seven, its level
/// would be floor(700 x 0.1999) = 139, capping no one, while W, which only
/// valid keys carry, would still be 500: each of the other five at 20%,
/// above the cap (the condition of the network's Lean cap proof).
#[test]
fn accounts_whose_keys_are_all_pooled_are_not_live() {
    let rd = keys::provisional::registry_domain();
    let shared = bls("pooled shared");
    let own: Vec<keys::bls::SecretKey> = (0..5).map(|i| bls(&format!("pooled own {}", i))).collect();
    let mut book = GrantBook::new();
    let mut ids: BTreeMap<B32, Vec<Address>> = BTreeMap::new();
    let (mut tdh, mut lease) = (BTreeMap::new(), LeaseBook::new());
    let mut cids = Vec::new();
    for i in 0..7 {
        let (secret, w) = wallet(&format!("pooled {}", i));
        let key = own.get(i).unwrap_or(&shared);
        book.insert(validate_grant(&grant(&secret, 1, 10, &[(key, 1)], &rd), &rd, true).unwrap());
        let cid = commit::tdh::cid(&[w]).unwrap();
        ids.insert(cid, vec![w]);
        tdh.insert(cid, 100u64);
        // Every account voted: only the valid key is missing for two.
        lease.record(cid, DAY);
        cids.push(cid);
    }
    let resolved = resolve_cycle(&book, DAY, &ids, 100);
    assert!(resolved.pooled.contains(&shared.public_key().key_id()));
    for (i, cid) in cids.iter().enumerate() {
        assert_eq!(resolved.accounts[cid].keys.is_empty(), i >= 5);
    }
    let (ex, none) = (ExclusionBook::new(), GroupSet::none());
    let b = build_roster(&RosterInputs {
        cycle_day: DAY,
        weight_basis: [5; 32],
        identity_tdh: &tdh,
        identity_wallets: &ids,
        resolved: &resolved,
        lease: &lease,
        exclusions: &ex,
        groups: &none,
    })
    .unwrap();
    assert_eq!((b.parties, b.cap_inactive, b.w), (5, true, 500));
    let mut live = cids[..5].to_vec();
    live.sort();
    assert_eq!(b.counted.keys().copied().collect::<Vec<_>>(), live);
    assert_eq!(b.raw_registered_tdh, 500);
    assert_eq!(b.roster.entries.len(), 5);
    assert!(b.roster.entries.iter().all(|e| e.weight == 100 && !cids[5..].contains(&e.cid)));
    // Counting the two: the level caps no one, but W stays 500.
    let seven: Vec<Party> = cids.iter().map(|c| Party::new(*c, 100)).collect();
    let wf = water_fill(&seven);
    assert_eq!((wf.cap_inactive, wf.level, wf.capped), (false, Some(139), 0));
    assert_eq!(wf.counted.iter().sum::<u64>(), 700);
    assert!(100 * BPS > CAP_BPS * b.w, "each of the five would hold 20% of W");
}

/// More keys qualify than a Roster object holds: accounts are admitted by
/// descending TDH until the next would not fit, and the roster encodes.
#[test]
fn oversized_roster_admits_by_tdh_and_encodes() {
    let per = 16;
    let accounts_n = ROSTER_ENTRIES_MAX / per + 2;
    let keys = pubkeys(accounts_n * per);
    let accounts = (0..accounts_n)
        .map(|i| {
            let cid = keccak256(&(i as u64).to_be_bytes());
            let ks = (0..per).map(|j| (keys[i * per + j], 1)).collect();
            (cid, 1_000 + i as u64, vec![Address([0x11; 20])], ks)
        })
        .collect();
    let w = world(accounts);
    let ex = ExclusionBook::new();
    let none = GroupSet::none();
    let b = build_roster(&inputs(&w, &ex, &none)).unwrap();
    assert!(accounts_n * per > ROSTER_ENTRIES_MAX);
    assert!(b.roster.entries.len() <= ROSTER_ENTRIES_MAX);
    assert_eq!(b.roster.entries.len(), (ROSTER_ENTRIES_MAX / per) * per);
    let bytes = b.roster.encode().unwrap();
    assert_eq!(Roster::decode(&bytes).unwrap().root().unwrap(), (b.root, b.w));
    // The lightest accounts are the ones left out, and W, the cap and the
    // raw registered TDH see only admitted accounts.
    let lightest = keccak256(&0u64.to_be_bytes());
    assert!(!b.roster.entries.iter().any(|e| e.cid == lightest));
    assert_eq!(b.raw_registered_tdh, (2..accounts_n as u64).map(|i| 1_000 + i).sum::<u64>());
    // The same rule at a small budget.
    let small = build_roster_within(&inputs(&w, &ex, &none), 40).unwrap();
    assert_eq!(small.roster.entries.len(), 32);
}

/// More accounts excluded than a certificate lists: it lists those with the
/// most TDH, and it encodes.
#[test]
fn excluded_beyond_the_bound_still_encode() {
    let nid = keys::provisional::network_id();
    let pk_keys: Vec<keys::bls::SecretKey> = (0..6).map(|i| bls(&format!("roster ex {}", i))).collect();
    let mut accounts: Vec<Account> = pk_keys
        .iter()
        .enumerate()
        .map(|(i, k)| ([i as u8 + 1; 32], 10_000, vec![Address([i as u8 + 1; 20])], vec![(k.public_key(), 1)]))
        .collect();
    let mut ex = ExclusionBook::new();
    let n_ex = CERT_EXCLUDED_MAX + 100;
    for i in 0..n_ex as u64 {
        let cid = keccak256(&i.to_be_bytes());
        accounts.push((cid, 1 + i, vec![Address([0x22; 20])], vec![]));
        ex.record(cid, keccak256(&cid), DAY - 1, DAY - 1);
    }
    let w = world(accounts);
    let none = GroupSet::none();
    let b = build_roster(&inputs(&w, &ex, &none)).unwrap();
    assert_eq!(ex.excluded_at(DAY).len(), n_ex);
    assert_eq!(b.excluded.len(), CERT_EXCLUDED_MAX);
    // The heaviest are listed: TDH 101 and up, so the 100 lightest are not.
    assert!(!b.excluded.contains(&keccak256(&0u64.to_be_bytes())));
    assert!(b.excluded.contains(&keccak256(&(n_ex as u64 - 1).to_be_bytes())));
    assert!(b.excluded.windows(2).all(|p| p[0] < p[1]));
    // A certificate from this roster encodes and verifies.
    let h = header(DAY, "R", 1_000_000);
    let root = cycle_root(&h, &nid);
    let window = Window::normal(DAY);
    let mut votes = VoteSet::new(DAY);
    for (i, k) in pk_keys.iter().enumerate() {
        let v = Vote {
            cycle_day: DAY,
            cycle_root: root,
            source_class: SourceClass::Verified,
            key_id: k.public_key().key_id(),
            grant_hash: keccak256(&[i as u8 + 1; 32]),
            signature: vote_sig(k, &nid, DAY, &root, SourceClass::Verified),
        };
        votes.insert(validate_vote(&v, &nid, &window, &w.resolved, &ex, window.opens + 60).unwrap()).unwrap();
    }
    let roots = held_roots(&b, &ex, &votes, &[]);
    let ctx = CertContext {
        network_id: nid,
        build: &b,
        network_tdh: 1_000_000,
        window,
        now: window.final_at(),
        exclusions: &ex,
        held_roots: &roots,
    };
    let c = assemble(&ctx, &h, &votes).unwrap().unwrap();
    assert_eq!(c.excluded_accounts.len(), CERT_EXCLUDED_MAX);
    let bytes = c.encode().unwrap();
    verify_with_local_roster(&protocol::messages::Certificate::decode(&bytes).unwrap(), &b, &nid).unwrap();
}

/// AGREE-02 (rc.8): a roster's build made again from the Roster object and
/// a certificate made on it, as a restarted node does for a certificate on
/// a roster its books no longer build, is the build itself. Random worlds
/// of D115's groups and accounts of 1 to 16 keys with random shares: every
/// field certificates read is the original's, and so are the raw slices
/// wherever no valid key of the account was left out for a zero slice.
#[test]
fn a_roster_s_build_is_made_again_from_the_roster_and_its_certificate() {
    use protocol::messages::{flags, Certificate};
    use protocol::roster::build_from_roster;
    let g = GroupSet::d115();
    let pool = pubkeys(16 * 14);
    let mut rng = Rng(2_202);
    let ex = ExclusionBook::new();
    let (mut exact, mut rounds) = (0, 0);
    for round in 0..200 {
        let mut accounts = Vec::new();
        let mut next_key = 0;
        let n = 3 + rng.below(11) as usize;
        for i in 0..n {
            let nk = 1 + rng.below(16) as usize;
            let keys: Vec<(PublicKey, u16)> =
                (0..nk).map(|j| (pool[next_key + j], 1 + rng.below(10_000) as u16)).collect();
            next_key += nk;
            accounts.push(([i as u8 + 1; 32], 1 + rng.below(200_000), vec![Address([i as u8; 20])], keys));
        }
        let w = world(accounts);
        let b = build_roster(&inputs(&w, &ex, &g)).unwrap();
        if b.roster.entries.is_empty() {
            continue;
        }
        rounds += 1;
        let cert = Certificate {
            cycle_day: DAY,
            header: header(DAY, "AGREE-02", 1_000_000),
            weight_basis: b.roster.weight_basis,
            roster_root: b.root,
            roster_count: b.roster.entries.len() as u32,
            w: b.w,
            groups: vec![],
            signed_weight: 0,
            raw_signed_tdh: 0,
            raw_registered_tdh: b.raw_registered_tdh,
            network_tdh: 1_000_000,
            signing_accounts: 0,
            flags: flags::FINAL | if b.cap_inactive { flags::CAP_INACTIVE } else { 0 },
            excluded_accounts: b.excluded.clone(),
        };
        let share = |e: &protocol::messages::RosterEntry| w.resolved.key(&e.key_id).map(|(_, k)| k.share);
        let again = build_from_roster(b.roster.clone(), &cert, &w.tdh, share).unwrap();
        assert_eq!(
            (&again.roster, again.root, again.w, again.cap_inactive, again.raw_registered_tdh),
            (&b.roster, b.root, b.w, b.cap_inactive, b.raw_registered_tdh),
            "round {round}"
        );
        assert_eq!((&again.counted, &again.excluded), (&b.counted, &b.excluded), "round {round}");
        let all_on_roster =
            w.resolved.accounts.values().all(|a| a.keys.iter().all(|k| b.roster.index_of(&k.key_id).is_some()));
        if all_on_roster {
            exact += 1;
            assert_eq!(again.raw_slices, b.raw_slices, "round {round}");
        }
        // A certificate on another roster is refused.
        let mut other = cert.clone();
        other.roster_root = [9; 32];
        assert!(build_from_roster(b.roster.clone(), &other, &w.tdh, share).is_err());
    }
    assert!(exact * 2 > rounds, "most rounds keep every key: {exact} of {rounds}");
}
