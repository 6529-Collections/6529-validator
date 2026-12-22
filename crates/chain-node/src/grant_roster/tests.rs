//! The grant side over test grants: test wallets (`Wallet::from_seed`, the
//! secret the seed's keccak256) sign daily ValidatorGrants naming test
//! validator keys (IETF KeyGen over `keccak256("P61 test validator key
//! i")`), each key with its daily possession proof, under a test
//! registryDomain.

use super::*;
use chain_block::genesis::left_out::{LeftOutFile, Reason};
use chain_block::genesis::{decode_v2, entry0};
use chain_exec::consensus::Counted;
use chain_exec::tdh::TdhLeaf;
use chain_tx::hash::keccak256;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::testing::Wallet;
use protocol::messages::GrantKey;

const N0: u32 = 20_769;

fn domain() -> B32 {
    keccak256(b"grant roster test registry")
}

fn nid() -> B32 {
    genesis::first_chain_network_id()
}

/// The keys crate's BLS behind chain-exec's `Bls`, for the key checks the
/// builder makes; the grant side checks the proofs itself.
struct TestBls;

impl Bls for TestBls {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        keys::bls::PublicKey::from_bytes(pubkey).is_ok()
    }
    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        keys::bls::Signature::from_bytes(sig).is_ok()
    }
    fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
        false
    }
    fn verify_counted(&self, _: &B32, _: &[(&[u8; 48], u16)], _: &[u8; 96]) -> Counted {
        Counted::Fails
    }
    fn key_sum(&self, _: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        None
    }
    fn verify_sum(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> Counted {
        Counted::Fails
    }

    fn keep_roster(&self, _: &[[u8; 48]]) {}

    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

fn bls_key(i: u32) -> keys::bls::SecretKey {
    keys::bls::SecretKey::from_ikm(&keccak256(format!("P61 test validator key {i}").as_bytes())).unwrap()
}

/// A daily grant by the wallet of `seed`, naming test keys `(i, share)`
/// with their daily proofs, signed by the wallet.
fn grant(seed: &str, named: &[(u32, u16)], auth_version: u64, ref_block: u64) -> Grant {
    let account = keys::Address(Wallet::from_seed(seed.as_bytes()).address());
    let keys = named
        .iter()
        .map(|&(i, share)| {
            let sk = bls_key(i);
            GrantKey { pubkey: sk.public_key(), share, pop: sk.sign_pop(&domain(), &account) }
        })
        .collect();
    let mut g = Grant {
        account,
        auth_version,
        ref_block_number: ref_block,
        ref_block_hash: [5; 32],
        keys,
        wallet_signature: [0; 65],
    };
    g.wallet_signature = keys::eip712::sign(&keccak256(seed.as_bytes()), &g.grant_hash(&domain())).unwrap();
    g
}

fn address(seed: &str) -> [u8; 20] {
    Wallet::from_seed(seed.as_bytes()).address()
}

/// The TDH day N0 - 1, each seed's wallet alone with `tdh`.
fn day(seeds: &[(&str, u64)]) -> WalletList {
    let mut leaves: Vec<TdhLeaf> = seeds
        .iter()
        .map(|(s, t)| TdhLeaf {
            wallet: address(s),
            cid: keccak256(&address(s)),
            identity_tdh: *t,
            wallet_tdh: *t,
            wallet_count: 1,
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    WalletList { day: N0 - 1, leaves }
}

fn schedule() -> Vec<u8> {
    entry0(&Rules::v1(nid()), u64::from(N0) * DAY_MS).unwrap()
}

/// A grants book's body: the format byte, the count, each grant.
fn body(grants: &[Grant]) -> Vec<u8> {
    body_of(&grants.iter().map(|g| g.encode().unwrap()).collect::<Vec<_>>())
}

/// A grants book's body of entries as a node writes them: each one's CE
/// bytes, of either schema version.
fn body_of(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![BOOK_FORMAT];
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for ce in entries {
        out.extend_from_slice(&(ce.len() as u32).to_be_bytes());
        out.extend_from_slice(ce);
    }
    out
}

/// A grants book as a node keeps it: its body sealed with its SHA-256.
fn book(grants: &[Grant]) -> Vec<u8> {
    seal_book(&body(grants))
}

fn build(grants: &[Grant], cutoff: u64, wallets: &WalletList) -> Result<FromGrants, Refusal> {
    roster(&nid(), &schedule(), grants, cutoff, wallets, None, &domain(), &TestBls)
}

/// `build` with the daily network's roster for cycle N0, the identities
/// `cids` on it, each of weight 1.
fn build_daily(grants: &[Grant], cutoff: u64, wallets: &WalletList, cids: &[B32]) -> Result<FromGrants, Refusal> {
    let daily = DailyRoster {
        cycle_day: N0,
        root: [0; 32],
        w: cids.len() as u64,
        keys: cids.len(),
        identities: cids.iter().map(|c| (*c, 1)).collect(),
    };
    roster(&nid(), &schedule(), grants, cutoff, wallets, Some(&daily), &domain(), &TestBls)
}

#[test]
fn each_validator_is_seated_by_its_daily_grant() {
    let grants = [grant("g a", &[(0, 1), (1, 3)], 1, 100), grant("g b", &[(2, 10_000)], 1, 100)];
    // Through the grants book's bytes, as a node keeps them.
    let read = read_book(&book(&grants)).unwrap();
    assert_eq!(read, grants);
    let r = build(&read, 150, &day(&[("g a", 300), ("g b", 70)])).unwrap();
    assert!(r.omitted.is_empty());
    let file = decode_v2(&r.roster.bytes).unwrap();
    assert_eq!(file, r.roster.file);
    // Each account is its grant in the Authorization form: the account as
    // the wallet, the daily proofs and the wallet's signature as they were.
    for g in &grants {
        let a = file.accounts.iter().find(|x| x.auth.wallet == g.account.0).unwrap();
        assert_eq!(a.auth, authorization_of(g));
        assert_eq!(a.auth.keys[0].pop, g.keys[0].pop.to_bytes());
    }
    let weights: Vec<u64> = [address("g a"), address("g b")]
        .iter()
        .map(|w| file.accounts.iter().find(|x| x.auth.wallet == *w).unwrap().weight)
        .collect();
    assert_eq!(weights, [300, 70]);
}

#[test]
fn a_wallets_grant_is_its_latest_at_the_cutoff() {
    // authVersion 2 has a refBlock past the first cutoff: at 200 the
    // wallet's grant is version 1, at 400 version 2.
    let grants = [grant("g c", &[(3, 1)], 1, 100), grant("g c", &[(4, 1)], 2, 300)];
    let wallets = day(&[("g c", 10)]);
    let at = |cutoff| build(&grants, cutoff, &wallets).unwrap().roster.file.accounts[0].auth.auth_version;
    assert_eq!((at(200), at(400)), (1, 2));
    // Before the first grant's refBlock: no grant at the cutoff.
    let Err(Refusal::NoAccount) = build(&grants, 50, &wallets) else { panic!("seated before its grant") };
}

#[test]
fn void_revoked_invalid_and_late_grants_are_left_out_and_listed() {
    let wallets =
        day(&[("g ok", 10), ("g void", 10), ("g revoked", 10), ("g bad", 10), ("g late", 10), ("g fixed", 10)]);
    let mut forged = grant("g fixed", &[(13, 1)], 2, 100);
    forged.wallet_signature = grant("g ok", &[(13, 1)], 2, 100).wallet_signature;
    let grants = [
        grant("g ok", &[(5, 1)], 1, 100),
        // Two different grants on one authVersion: void.
        grant("g void", &[(6, 1)], 3, 100),
        grant("g void", &[(7, 1)], 3, 100),
        // The latest names no key.
        grant("g revoked", &[(8, 1)], 1, 100),
        grant("g revoked", &[], 2, 100),
        // Signed by another wallet.
        Grant {
            wallet_signature: grant("g ok", &[(9, 1)], 1, 100).wallet_signature,
            ..grant("g bad", &[(9, 1)], 1, 100)
        },
        // Its refBlock past the cutoff.
        grant("g late", &[(10, 1)], 1, 900),
        // A forged later grant beside a good earlier one: the good one seats
        // the wallet, and the forged one is listed.
        grant("g fixed", &[(12, 1)], 1, 100),
        forged,
    ];
    let r = build(&grants, 500, &wallets).unwrap();
    let seated: Vec<[u8; 20]> = r.roster.file.accounts.iter().map(|a| a.auth.wallet).collect();
    let mut want = vec![address("g ok"), address("g fixed")];
    want.sort();
    assert_eq!(seated, want);
    let why = |s: &str| r.omitted.iter().filter(|(w, _)| *w == address(s)).map(|(_, o)| o.clone()).collect::<Vec<_>>();
    assert_eq!(why("g void"), vec![Omitted::Void(3)]);
    assert_eq!(why("g revoked"), vec![Omitted::Revoked]);
    assert_eq!(why("g bad"), vec![Omitted::Invalid(GrantError::WrongSigner)]);
    assert_eq!(why("g late"), vec![Omitted::NotAtCutoff]);
    // A seated wallet is never left out; its failed grant is listed apart.
    assert_eq!(why("g fixed"), vec![]);
    assert_eq!(
        r.invalid_grants,
        vec![(address("g bad"), GrantError::WrongSigner), (address("g fixed"), GrantError::WrongSigner)]
    );
    assert!(r.omitted.windows(2).all(|p| p[0].0 < p[1].0), "each wallet once, ascending");
    // The fixed wallet's seat is its good grant.
    let fixed = r.roster.file.accounts.iter().find(|a| a.auth.wallet == address("g fixed")).unwrap();
    assert_eq!(fixed.auth.auth_version, 1);
}

#[test]
fn a_book_is_read_through_its_trailer() {
    // A node seals its book with the SHA-256 of its bytes (node/store.rs):
    // the book reads only through it.
    let grants = [grant("g a", &[(0, 1)], 1, 100)];
    let good = book(&grants);
    assert_eq!(good.len(), body(&grants).len() + 32);
    assert_eq!(read_book(&good).unwrap(), grants);
    let mut flipped = good.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert!(read_book(&flipped).unwrap_err().contains("trailer doesn't match"));
    let mut changed = good.clone();
    changed[7] ^= 1;
    assert!(read_book(&changed).unwrap_err().contains("trailer doesn't match"), "a grant's byte changed");
    assert!(read_book(&body(&grants)).unwrap_err().contains("no SHA-256 trailer"), "a book with no trailer");
    assert!(read_book(&[]).is_err());
}

#[test]
fn a_bad_book_does_not_read() {
    let good = body(&[grant("g a", &[(0, 1)], 1, 100)]);
    let mut other = good.clone();
    other[0] = 2;
    assert!(read_book(&seal_book(&other)).unwrap_err().contains("unknown format"));
    assert!(read_book(&seal_book(&good[..good.len() - 1])).unwrap_err().contains("ends inside"));
    let mut more = good.clone();
    more.push(0);
    assert!(read_book(&seal_book(&more)).unwrap_err().contains("after its grants"));
}

#[test]
fn a_delegate_s_grant_in_the_book_is_passed_over() {
    // A node keeps a delegate's grant (schemaVersion 2) in its book as it
    // travelled. A genesis file's authorizations are the wallets' own, so
    // the book reads without it, and the grants around it are kept.
    let own = [grant("g a", &[(0, 1)], 1, 100), grant("g b", &[(1, 1)], 1, 100)];
    let mut by_delegate = DelegateGrant { grant: grant("g c", &[(2, 1)], 1, 100), delegate_seq: 3 };
    let digest = by_delegate.grant_hash(&domain());
    by_delegate.grant.wallet_signature = keys::eip712::sign(&keccak256(b"g c's delegate"), &digest).unwrap();
    let mut entries = [own[0].encode().unwrap(), by_delegate.encode().unwrap(), own[1].encode().unwrap()];
    assert_eq!(entries[1].len(), entries[0].len() + 8, "the delegate's grant is the second entry");
    assert_eq!(read_book(&seal_book(&body_of(&entries))).unwrap(), own);
    // An entry of another schema version still refuses the book.
    entries[1][3] = 3;
    let refused = read_book(&seal_book(&body_of(&entries))).unwrap_err();
    assert!(refused.contains("grant 1 does not decode"), "{refused}");
}

#[test]
fn a_grant_whose_ref_block_is_the_cutoff_is_effective() {
    // P53 5.2: effective at B_N when refBlockNumber <= B_N.
    let grants = [grant("g edge", &[(14, 1)], 1, 150)];
    let wallets = day(&[("g edge", 10)]);
    assert_eq!(build(&grants, 150, &wallets).unwrap().roster.file.accounts.len(), 1);
    let Err(Refusal::NoAccount) = build(&grants, 149, &wallets) else { panic!("seated before its refBlock") };
}

/// The TDH day N0 - 1 with each group of seeds one identity: its cid the
/// group's first wallet's, each wallet its own TDH.
fn clusters(groups: &[&[(&str, u64)]]) -> WalletList {
    let mut leaves = Vec::new();
    for g in groups {
        let cid = keccak256(&address(g[0].0));
        let sum: u64 = g.iter().map(|(_, t)| t).sum();
        for (s, t) in g.iter() {
            leaves.push(TdhLeaf {
                wallet: address(s),
                cid,
                identity_tdh: sum,
                wallet_tdh: *t,
                wallet_count: g.len() as u8,
            });
        }
    }
    leaves.sort_by_key(|l| l.wallet);
    WalletList { day: N0 - 1, leaves }
}

fn omitted_of(r: &FromGrants, seed: &str) -> Option<Omitted> {
    r.omitted.iter().find(|(w, _)| *w == address(seed)).map(|(_, o)| o.clone())
}

fn seated(r: &FromGrants) -> Vec<[u8; 20]> {
    r.roster.file.accounts.iter().map(|a| a.auth.wallet).collect()
}

#[test]
fn an_identity_seats_its_pick_alone() {
    // The spec lane's ruling of 11 Nov: per cid, P53 5.3's resolve, the
    // greatest (refBlockNumber, authVersion); only its wallet is seated,
    // the cid's other wallets are stale. A tie seats none of the cid, nor
    // does a pick that names no key.
    let wallets = clusters(&[
        &[("c a", 300), ("c b", 100)],
        &[("c tie 1", 50), ("c tie 2", 50), ("c tie old", 50)],
        &[("c kept", 40), ("c revoker", 40)],
        &[("c alone", 70)],
    ]);
    let grants = [
        grant("c a", &[(20, 1)], 1, 100),
        // The later refBlock wins, whatever the authVersion.
        grant("c b", &[(21, 1)], 1, 120),
        grant("c tie 1", &[(22, 1)], 2, 100),
        grant("c tie 2", &[(23, 1)], 2, 100),
        grant("c tie old", &[(24, 1)], 9, 90),
        grant("c kept", &[(25, 1)], 1, 100),
        grant("c revoker", &[], 1, 130),
        grant("c alone", &[(26, 1)], 1, 100),
    ];
    let r = build(&grants, 500, &wallets).unwrap();
    let mut want = vec![address("c b"), address("c alone")];
    want.sort();
    assert_eq!(seated(&r), want);
    assert_eq!(omitted_of(&r, "c a"), Some(Omitted::Stale));
    assert_eq!((omitted_of(&r, "c tie 1"), omitted_of(&r, "c tie 2")), (Some(Omitted::Tie), Some(Omitted::Tie)));
    assert_eq!(omitted_of(&r, "c tie old"), Some(Omitted::Stale));
    assert_eq!((omitted_of(&r, "c revoker"), omitted_of(&r, "c kept")), (Some(Omitted::Revoked), Some(Omitted::Stale)));
    // The seated wallet weighs its identity's TDH, 300 + 100, not its own
    // 100: the owner's rule of 11 Nov.
    let b = r.roster.file.accounts.iter().find(|a| a.auth.wallet == address("c b")).unwrap();
    assert_eq!(b.weight, 400);
    // With the later grant gone, the earlier wallet is the pick.
    let r = build(&[grants[0].clone()], 500, &wallets).unwrap();
    assert_eq!(seated(&r), [address("c a")]);
}

#[test]
fn a_key_two_seated_grants_name_is_pooled() {
    // The coordinator's ruling B: after the identity pass, a key named by
    // two or more grants still seated leaves every one of them out. A
    // stale grant's keys pool nothing.
    let wallets =
        clusters(&[&[("p x", 10)], &[("p y", 10)], &[("p z", 10)], &[("p stale", 10), ("p pick", 10)], &[("p w", 10)]]);
    let grants = [
        grant("p x", &[(30, 1)], 1, 100),
        grant("p y", &[(30, 1), (31, 1)], 1, 100),
        grant("p z", &[(32, 1)], 1, 100),
        grant("p stale", &[(33, 1)], 1, 100),
        grant("p pick", &[(34, 1)], 1, 110),
        grant("p w", &[(33, 1)], 1, 100),
    ];
    let r = build(&grants, 500, &wallets).unwrap();
    assert_eq!((omitted_of(&r, "p x"), omitted_of(&r, "p y")), (Some(Omitted::PooledKey), Some(Omitted::PooledKey)));
    assert_eq!(omitted_of(&r, "p stale"), Some(Omitted::Stale));
    let mut want = vec![address("p z"), address("p pick"), address("p w")];
    want.sort();
    assert_eq!(seated(&r), want, "key 33 is p w's alone once p stale is stale");
}

#[test]
fn each_reason_lands_in_the_left_out_file() {
    use chain_block::genesis::left_out::Reason;
    let wallets = clusters(&[
        &[("l seat", 10)],
        &[("l zero", 0)],
        &[("l late", 10)],
        &[("l pick", 10), ("l stale", 10)],
        &[("l revoked", 10)],
        &[("l pool 1", 10)],
        &[("l pool 2", 10)],
        &[("l tie 1", 10), ("l tie 2", 10)],
        &[("l void", 10)],
        &[("l bad", 10)],
    ]);
    let bad = grant("l bad", &[(51, 1)], 1, 100);
    let grants = [
        grant("l seat", &[(40, 1)], 1, 100),
        grant("l zero", &[(41, 1)], 1, 100),
        grant("l noleaf", &[(42, 1)], 1, 100),
        grant("l late", &[(43, 1)], 1, 900),
        grant("l pick", &[(44, 1)], 1, 120),
        grant("l stale", &[(45, 1)], 1, 100),
        grant("l revoked", &[], 1, 100),
        grant("l pool 1", &[(46, 1)], 1, 100),
        grant("l pool 2", &[(46, 1)], 1, 100),
        grant("l tie 1", &[(47, 1)], 1, 100),
        grant("l tie 2", &[(48, 1)], 1, 100),
        grant("l void", &[(49, 1)], 2, 100),
        grant("l void", &[(50, 1)], 2, 100),
        Grant { wallet_signature: grant("l seat", &[(51, 1)], 1, 100).wallet_signature, ..bad },
    ];
    let r = build(&grants, 500, &wallets).unwrap();
    let f = r.left_out_file();
    assert_eq!(f.tdh_day, N0 - 1);
    let want = [
        ("l zero", Reason::ZeroWeight),
        ("l noleaf", Reason::NoLeaf),
        ("l late", Reason::NoGrant),
        ("l revoked", Reason::NoKey),
        ("l stale", Reason::Stale),
        ("l pool 1", Reason::PooledKey),
        ("l pool 2", Reason::PooledKey),
        ("l tie 1", Reason::Tie),
        ("l tie 2", Reason::Tie),
        ("l void", Reason::Void),
        ("l bad", Reason::Invalid),
    ];
    let mut want: Vec<([u8; 20], Reason)> = want.iter().map(|(s, r)| (address(s), *r)).collect();
    want.sort();
    assert_eq!(f.wallets, want);
    assert_eq!(seated(&r).len(), 2, "l seat and l pick");
    let bytes = f.encode().unwrap();
    assert_eq!(LeftOutFile::decode(&bytes), Some(f));
}

/// `g` with its wallet signature taken from another wallet's grant: it
/// fails P53 §7.3's signature check.
fn forged(g: Grant) -> Grant {
    let other = grant("f forger", &[(60, 1)], g.auth_version, g.ref_block_number);
    Grant { wallet_signature: other.wallet_signature, ..g }
}

#[test]
fn an_invalid_grant_takes_no_part_in_the_pick() {
    // The coordinator's must of 11 Nov (the spec review of draft A): P53
    // §7.3's checks come first, and only valid grants take part in
    // grant_N, the void rule and the identity's pick.
    let wallets = clusters(&[&[("f real", 50)], &[("f same", 50)], &[("f held", 50), ("f thief", 50)]]);
    let grants = [
        // A forged grant at a higher authVersion: grant_N stays the real one.
        grant("f real", &[(61, 1)], 1, 100),
        forged(grant("f real", &[(62, 1)], 2, 100)),
        // A forged grant at the real one's authVersion: no void.
        grant("f same", &[(63, 1)], 3, 100),
        forged(grant("f same", &[(64, 1)], 3, 100)),
        // In one identity, a forged grant at a later refBlock, which would
        // win the pick, and one that would tie: the real one is seated.
        grant("f held", &[(65, 1)], 1, 100),
        forged(grant("f thief", &[(66, 1)], 1, 200)),
        forged(grant("f thief", &[(67, 1)], 1, 100)),
    ];
    let r = build(&grants, 500, &wallets).unwrap();
    let a = |s: &str| r.roster.file.accounts.iter().find(|a| a.auth.wallet == address(s)).map(|a| a.auth.clone());
    assert_eq!(a("f real"), Some(authorization_of(&grants[0])));
    assert_eq!(a("f same"), Some(authorization_of(&grants[2])));
    assert_eq!(a("f held"), Some(authorization_of(&grants[4])));
    assert_eq!(omitted_of(&r, "f thief"), Some(Omitted::Invalid(GrantError::WrongSigner)));
    assert_eq!(omitted_of(&r, "f held"), None, "not stale, not a tie");
    assert_eq!(r.invalid_grants.len(), 4);
}

/// The cid `clusters` gives the group whose first wallet is `seed`'s.
fn cid(seed: &str) -> B32 {
    keccak256(&address(seed))
}

#[test]
fn a_pick_off_the_daily_roster_is_left_out_after_pools() {
    // The coordinator's option (a) of 11 Nov, 8.1's third pass at
    // the reference: a pick whose identity is not on Roster_N is left
    // out, after pools, which count over every pick.
    let wallets = clusters(&[
        &[("d on", 10)],
        &[("d off", 10)],
        &[("d off pool", 10)],
        &[("d on pool", 10)],
        &[("d stale", 10), ("d pick", 10)],
    ]);
    let grants = [
        grant("d on", &[(70, 1)], 1, 100),
        grant("d off", &[(71, 1)], 1, 100),
        grant("d off pool", &[(72, 1)], 1, 100),
        grant("d on pool", &[(72, 1), (73, 1)], 1, 100),
        grant("d stale", &[(74, 1)], 1, 100),
        grant("d pick", &[(75, 1)], 1, 110),
    ];
    let live = [cid("d on"), cid("d on pool"), cid("d stale")];
    let r = build_daily(&grants, 500, &wallets, &live).unwrap();
    let mut want = vec![address("d on"), address("d pick")];
    want.sort();
    assert_eq!(seated(&r), want);
    assert_eq!(omitted_of(&r, "d off"), Some(Omitted::NotOnDailyRoster));
    assert_eq!(
        (omitted_of(&r, "d off pool"), omitted_of(&r, "d on pool")),
        (Some(Omitted::PooledKey), Some(Omitted::PooledKey)),
        "a pick off the daily roster still pools"
    );
    assert_eq!(omitted_of(&r, "d stale"), Some(Omitted::Stale));
    let f = r.left_out_file();
    let reason = |s: &str| f.wallets.iter().find(|(w, _)| *w == address(s)).map(|(_, r)| *r);
    assert_eq!(reason("d off"), Some(Reason::NotOnDailyRoster));
    // With no daily roster, a devnet's, the pass is not run.
    assert_eq!(seated(&build(&grants, 500, &wallets).unwrap()).len(), 3);
}

#[test]
fn a_wallet_off_the_list_is_left_out_first() {
    // 8.1's first pass: a wallet not on the list is left out whatever its
    // grants, void, invalid or late, and as it is no pick, it pools
    // nothing.
    let wallets = clusters(&[&[("o on", 10)]]);
    let grants = [
        grant("o on", &[(80, 1)], 1, 100),
        grant("o off", &[(80, 1)], 1, 100),
        grant("o void", &[(81, 1)], 2, 100),
        grant("o void", &[(82, 1)], 2, 100),
        forged(grant("o bad", &[(83, 1)], 1, 100)),
        grant("o late", &[(84, 1)], 1, 900),
    ];
    let r = build(&grants, 500, &wallets).unwrap();
    assert_eq!(seated(&r), [address("o on")]);
    for s in ["o off", "o void", "o bad", "o late"] {
        assert_eq!(omitted_of(&r, s), Some(Omitted::NotOnList), "{s}");
    }
    assert_eq!(r.invalid_grants, vec![(address("o bad"), GrantError::WrongSigner)]);
    assert!(r.left_out_file().wallets.iter().all(|(w, why)| *w == address("o on") || *why == Reason::NoLeaf));
}

#[test]
fn a_grant_past_the_cutoff_voids_nothing() {
    // 8.1: a void needs both grants at or before the cutoff, and
    // two copies of one grant are one grant.
    let wallets = day(&[("v t", 10), ("v twice", 10), ("v both", 10)]);
    let once = grant("v twice", &[(91, 1)], 4, 100);
    let grants = [
        grant("v t", &[(90, 1)], 7, 100),
        grant("v t", &[(92, 1)], 7, 900),
        once.clone(),
        once,
        grant("v both", &[(93, 1)], 7, 100),
        grant("v both", &[(94, 1)], 7, 500),
    ];
    let r = build(&grants, 500, &wallets).unwrap();
    let mut want = vec![address("v t"), address("v twice")];
    want.sort();
    assert_eq!(seated(&r), want);
    let t = r.roster.file.accounts.iter().find(|a| a.auth.wallet == address("v t")).unwrap();
    assert_eq!(t.auth, authorization_of(&grants[0]));
    assert_eq!(omitted_of(&r, "v both"), Some(Omitted::Void(7)), "both at or before the cutoff");
    // Past the second grant's refBlock as well, the first one is void.
    let r = build(&grants, 900, &wallets).unwrap();
    assert_eq!(omitted_of(&r, "v t"), Some(Omitted::Void(7)));
}

/// A daily Roster object of cycle `day` as a node keeps it: each
/// `(key i, cid, weight)` an entry, keyIds ascending, sealed with its
/// SHA-256.
fn daily_roster_file(day: u32, entries: &[(u32, B32, u64)]) -> (protocol::messages::Roster, Vec<u8>) {
    let mut entries: Vec<protocol::messages::RosterEntry> = entries
        .iter()
        .map(|&(i, cid, weight)| {
            let pk = bls_key(i).public_key();
            protocol::messages::RosterEntry { key_id: pk.key_id(), pubkey: pk, cid, weight, grant_hash: [i as u8; 32] }
        })
        .collect();
    entries.sort_by_key(|e| e.key_id);
    let r = protocol::messages::Roster { cycle_day: day, weight_basis: [3; 32], entries };
    let body = r.encode().unwrap();
    let mut sealed = body.clone();
    sealed.extend_from_slice(&Sha256::digest(&body));
    (r, sealed)
}

#[test]
fn a_daily_roster_is_read_through_its_trailer() {
    let (a, b) = (cid("r one"), cid("r two"));
    let (r, sealed) = daily_roster_file(N0, &[(100, a, 30), (101, a, 20), (102, b, 7)]);
    let d = read_daily_roster(&sealed).unwrap();
    assert_eq!((d.cycle_day, d.keys), (N0, 3));
    assert_eq!((d.root, d.w), r.root().unwrap());
    assert_eq!(d.w, 57);
    // An identity's weight is its keys' slices together.
    assert_eq!(d.identities, BTreeMap::from([(a, 50), (b, 7)]));
    let mut flipped = sealed.clone();
    flipped[9] ^= 1;
    assert!(read_daily_roster(&flipped).unwrap_err().contains("trailer doesn't match"));
    let body = &sealed[..sealed.len() - 32];
    assert!(read_daily_roster(body).unwrap_err().contains("trailer doesn't match"), "no trailer");
    let mut more = body.to_vec();
    more.push(0);
    let more = [more.as_slice(), &Sha256::digest(&more)].concat();
    assert!(read_daily_roster(&more).unwrap_err().contains("does not decode"));
    assert!(read_daily_roster(&[0; 10]).is_err());
}

/// The seed of the reference's wallet `label`, vectors_consensus.py's
/// `wallet("sel-" + label)`: its secret is the seed's keccak256, as
/// `Wallet::from_seed` makes it.
fn sel(label: &str) -> String {
    format!("P61 consensus wallet sel-{label}")
}

#[test]
fn the_reference_selection_cases() {
    // CHAIN-SPEC's vector genesisGrantRoster.selection at the cut pin,
    // the reference (vectors_consensus.py's grant_selection_vectors):
    // its world, case by case, each case one cluster, its identityTDH its
    // wallets' sum, a wallet's weight its stored one, the cluster's
    // identityTDH (8.1), and the 17-wallet case's two leaves each read
    // alone. The daily roster holds every cid but two. The results are the
    // vector's, by the left-out file's names.
    assert_eq!(
        chain_tx::hash::hex(&address(&sel("a1"))),
        "0x775bf7f190378993a63e98390fae2ed0808e0c46",
        "the vector's a1"
    );
    let cutoff = 24_000_000;
    type Case =
        (&'static str, &'static [(&'static str, u64)], Vec<(&'static str, u64, u64, &'static [&'static str], bool)>);
    let world: Vec<Case> = vec![
        ("one wallet, seated", &[("a1", 100)], vec![("a1", 1, 100, &["a"], true)]),
        (
            "a consolidation",
            &[("b1", 60), ("b2", 40)],
            vec![("b1", 9, 100, &["b1"], true), ("b2", 3, 200, &["b2"], true)],
        ),
        ("sharing a key", &[("c1", 50), ("c2", 50)], vec![("c1", 1, 100, &["c"], true), ("c2", 2, 100, &["c"], true)]),
        ("a tie", &[("d1", 50), ("d2", 50)], vec![("d1", 4, 300, &["d1"], true), ("d2", 4, 300, &["d2"], true)]),
        ("no keys", &[("e1", 50), ("e2", 50)], vec![("e1", 5, 400, &[], true), ("e2", 2, 100, &["e2"], true)]),
        (
            "void",
            &[("f1", 50), ("f2", 50)],
            vec![("f1", 7, 500, &["f1"], true), ("f1", 7, 500, &["f1x"], true), ("f2", 1, 100, &["f2"], true)],
        ),
        (
            "past the cutoff",
            &[("h1", 100)],
            vec![("h1", 7, cutoff + 1, &["h1new"], true), ("h1", 6, cutoff, &["h1"], true)],
        ),
        ("a pool", &[("p1", 100)], vec![("p1", 1, 100, &["pool", "p1"], true)]),
        ("its other identity", &[("q1", 100)], vec![("q1", 1, 100, &["pool"], true)]),
        ("weight 0", &[("z1", 0)], vec![("z1", 1, 100, &["z1"], true)]),
        ("a weight-0 pool", &[("m1", 0)], vec![("m1", 1, 100, &["mpool"], true)]),
        ("its weighted other", &[("n1", 100)], vec![("n1", 1, 100, &["mpool", "n1"], true)]),
        ("not on the list", &[], vec![("j1", 1, 100, &["j1"], true)]),
        (
            "a weight-0 latest",
            &[("r1", 0), ("r2", 100)],
            vec![("r1", 2, 200, &["r1"], true), ("r2", 1, 100, &["r2"], true)],
        ),
        (
            "an invalid grant",
            &[("s1", 100)],
            vec![("s1", 1, 100, &["s1"], true), ("s1", 9, 100, &["s1x"], false), ("s1", 9, 100, &["s1y"], false)],
        ),
        ("a late void", &[("t1", 100)], vec![("t1", 7, 100, &["t1"], true), ("t1", 7, cutoff + 1, &["t1x"], true)]),
        ("off the daily roster", &[("u1", 100)], vec![("u1", 1, 100, &["u1"], true)]),
        ("a pool off the daily roster", &[("v1", 100)], vec![("v1", 1, 100, &["vpool"], true)]),
        ("its other, on it", &[("v2", 100)], vec![("v2", 1, 100, &["vpool", "v2"], true)]),
        (
            "a 17-wallet cluster",
            &[("w1", 5), ("w2", 7)],
            vec![("w1", 1, 100, &["w1"], true), ("w2", 1, 200, &["w2"], true)],
        ),
    ];
    let wide = "a 17-wallet cluster";
    let off_roster = ["off the daily roster", "a pool off the daily roster"];
    let mut key_of: BTreeMap<&str, u32> = BTreeMap::new();
    let (mut leaves, mut grants, mut live) = (Vec::new(), Vec::new(), Vec::new());
    for (n, (case, ws, gs)) in world.iter().enumerate() {
        let cid = keccak256(format!("selection cid {n}").as_bytes());
        if !off_roster.contains(case) {
            live.push(cid);
        }
        let sum: u64 = ws.iter().map(|(_, w)| w).sum();
        for (label, weight) in ws.iter() {
            leaves.push(TdhLeaf {
                wallet: address(&sel(label)),
                cid,
                identity_tdh: sum,
                wallet_tdh: *weight,
                wallet_count: if *case == wide { 17 } else { ws.len() as u8 },
            });
        }
        for (label, av, ref_block, keys, valid) in gs {
            // Each key label its own BLS key, numbered as first named.
            let named: Vec<(u32, u16)> = keys
                .iter()
                .map(|k| {
                    let next = 200 + key_of.len() as u32;
                    (*key_of.entry(k).or_insert(next), 10_000 / keys.len() as u16)
                })
                .collect();
            let g = grant(&sel(label), &named, *av, *ref_block);
            grants.push(if *valid { g } else { forged(g) });
        }
    }
    leaves.sort_by_key(|l| l.wallet);
    let wallets = WalletList { day: N0 - 1, leaves };
    let r = build_daily(&grants, cutoff, &wallets, &live).unwrap();
    let mut got: BTreeMap<[u8; 20], &str> = r.left_out_file().wallets.iter().map(|(w, why)| (*w, why.name())).collect();
    for a in &r.roster.file.accounts {
        got.insert(a.auth.wallet, "seated");
    }
    let want = [
        ("a1", "seated"),
        ("b2", "seated"),
        ("b1", "stale"),
        ("c2", "seated"),
        ("c1", "stale"),
        ("d1", "tie"),
        ("d2", "tie"),
        ("e1", "no_key"),
        ("e2", "stale"),
        ("f1", "void"),
        ("f2", "seated"),
        ("h1", "seated"),
        ("p1", "pooled_key"),
        ("q1", "pooled_key"),
        ("z1", "zero_weight"),
        ("m1", "pooled_key"),
        ("n1", "pooled_key"),
        ("j1", "no_leaf"),
        ("r1", "seated"),
        ("r2", "stale"),
        ("s1", "seated"),
        ("t1", "seated"),
        ("u1", "not_on_daily_roster"),
        ("v1", "pooled_key"),
        ("v2", "pooled_key"),
        ("w1", "seated"),
        ("w2", "seated"),
    ];
    for (l, why) in want {
        assert_eq!(got.get(&address(&sel(l))), Some(&why), "{l}");
    }
    assert_eq!(got.len(), want.len(), "no wallet beyond the vector's");
    // The seated grants: h1 by its authVersion 6, s1 by its valid 1, t1 by
    // its grant at refBlock 100; and the seated name no key twice, as the
    // anchor's check 10 needs.
    let seat = |l: &str| r.roster.file.accounts.iter().find(|a| a.auth.wallet == address(&sel(l))).unwrap();
    assert_eq!((seat("h1").auth.auth_version, seat("s1").auth.auth_version, seat("t1").auth.auth_version), (6, 1, 7));
    // The hot wallet r1 is seated at its cluster's 100, and the wide
    // cluster's wallets each at their own 5 and 7.
    assert_eq!((seat("r1").weight, seat("w1").weight, seat("w2").weight), (100, 5, 7));
    // The vector's other seats weigh their cluster's sum.
    assert_eq!((seat("b2").weight, seat("c2").weight, seat("f2").weight), (100, 100, 100));
    let mut named: Vec<[u8; 48]> =
        r.roster.file.accounts.iter().flat_map(|a| a.auth.keys.iter().map(|k| k.pubkey)).collect();
    let n = named.len();
    named.sort();
    named.dedup();
    assert_eq!(named.len(), n);
    assert_eq!(r.invalid_grants.len(), 2, "s1's two");
}

#[test]
fn a_leaf_above_16_wallets_is_resolved_alone() {
    // 8.1's pass 1 reads clusters as 5.2 does: a leaf
    // whose cluster has more than 16 wallets is a cluster of its own. So
    // two such wallets with grants are both seated, each at its own
    // walletTDH, and neither is stale, though the later grant would win
    // the cluster's resolve.
    let seeds: Vec<String> = (0..17).map(|i| format!("big {i}")).collect();
    let cid = keccak256(b"a cluster of 17");
    let tdh = |i: usize| 10 + i as u64;
    let sum: u64 = (0..17).map(tdh).sum();
    let mut leaves: Vec<TdhLeaf> = seeds
        .iter()
        .enumerate()
        .map(|(i, s)| TdhLeaf { wallet: address(s), cid, identity_tdh: sum, wallet_tdh: tdh(i), wallet_count: 17 })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    let wallets = WalletList { day: N0 - 1, leaves };
    let grants = [grant(&seeds[3], &[(110, 1)], 1, 100), grant(&seeds[9], &[(111, 1)], 1, 120)];
    let r = build(&grants, 500, &wallets).unwrap();
    assert!(r.omitted.is_empty(), "{:?}", r.omitted);
    let weight = |s: &str| r.roster.file.accounts.iter().find(|a| a.auth.wallet == address(s)).map(|a| a.weight);
    assert_eq!((weight(&seeds[3]), weight(&seeds[9])), (Some(tdh(3)), Some(tdh(9))));
    // The daily roster knows the identity by the list's cid, as the cut
    // pin's reference reads it, not by the lone cluster's.
    let r = build_daily(&grants, 500, &wallets, &[cid]).unwrap();
    assert!(r.omitted.is_empty(), "{:?}", r.omitted);
    // At 16 wallets the cluster is read whole: one pick, the later grant,
    // at the identity's TDH, and the other wallet stale.
    let mut whole = wallets.clone();
    whole.leaves.retain(|l| l.wallet != address(&seeds[16]));
    let sum16 = sum - tdh(16);
    for l in &mut whole.leaves {
        (l.wallet_count, l.identity_tdh) = (16, sum16);
    }
    let r = build(&grants, 500, &whole).unwrap();
    assert_eq!(seated(&r), [address(&seeds[9])]);
    assert_eq!(omitted_of(&r, &seeds[3]), Some(Omitted::Stale));
    assert_eq!(r.roster.file.accounts[0].weight, sum16);
}
