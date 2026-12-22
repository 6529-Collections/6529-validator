//! RosterFile v2, the first chain's genesis by daily grant (CHAIN-SPEC 8.1
//! and 4.7), through the anchor with real
//! secp256k1 and BLS:
//! - a v2 file seats each account by its daily grant, P53 §5.2's
//!   ValidatorGrant signature and §5.1's daily proofs under registryDomain,
//!   with no NETWORK_ID in either, and gives the anchor v1 gives the same
//!   accounts by chain authorizations: the same roster and the same state;
//! - the network swapped: a v2 account signed or proven for the chain, and a
//!   v1 account signed or proven for the daily network, are refused at
//!   checks 4 and 5 (0x0201, field 9; 0x2C12, field 7 and the key);
//! - the file's weight, as given, with no TDH day held: the anchor computes
//!   none (the release tooling does, by 8.1's per-wallet rule);
//! - the file's own rules and check 1, as for v1; no genesis
//!   authorization has a principal, a limited key or no key, v1 or v2
//!   (8.1), and the start check's seats are the
//!   wallets' address words;
//! - check 7 at the anchor: a v2 account is seated at its grant's
//!   authVersion as is, 0 included, and a later AUTH must exceed it; a v1
//!   account at 0 is refused (0x2C14, field 3), as today;
//! - the file's tdhDay before the genesis day, entry 0's: at it or later,
//!   v1 or v2, the anchor refuses the file, before its own rules;
//! - a version other than 1 or 2, built by hand, refused before anything.
//! - the registry domain the release configures (8.1 in
//!   draft A): a devnet's grants verified in its family's domain seat what
//!   the main grants seat; a grant in another family is refused both ways,
//!   at check 4 or, its proofs alone in another, check 5. rc.17's item 11:
//!   a v1 file's chain authorizations take the domain too, as does a
//!   block's AUTH item, in the family's salt on a devnet and the main salt
//!   refused (rc.16 took the main salt on every network);
//! - a node's start check (`verify_genesis_grants`): the release's
//!   genesis files against its pin, the pinned genesis files root or the
//!   chain's genesisMix, before any signature, then check 4 of the first
//!   account alone, v1 or v2, under the configured domain, writing
//!   nothing; it refuses files the pin does not name, a wrong domain, an
//!   empty roster and a roster file that does not decode, and its token
//!   is what every later check 4 and 5 takes.
//!
//! The chain runs on its own NETWORK_ID, `6529-chain-1`'s, apart from the
//! daily network's (1.1). The spec's genesisGrantRoster vector replays
//! here once it is vendored.

mod common;
#[path = "common/world.rs"]
mod world;

use chain_exec::consensus::auth::{self, AnchorRefused};
use chain_exec::typed::{self, ValidatorAuth};
use chain_state::keys;
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{GenesisAccount, RosterFile, ROSTER_AUTHORIZATIONS, ROSTER_GRANTS};
use chain_tx::hash::{address_word, keccak256, keccak256_parts, Abi, B32, ZERO32};
use chain_tx::ids::NETWORK_ID_CHAIN_1;
use world::*;

/// A genesis account: its wallet label, its keys (test key, share) and
/// its weight.
type Account = (&'static str, Vec<(usize, u16)>, u64);

/// Three accounts.
fn accounts() -> Vec<Account> {
    vec![("gg1", vec![(0, 1), (1, 1), (2, 2)], 1_000), ("gg2", vec![(3, 1), (4, 1)], 200), ("gg3", vec![(5, 1)], 150)]
}

fn world() -> World {
    World::new(&log_rules(NETWORK_ID_CHAIN_1), test_keys())
}

/// A roster file of `version` whose accounts `seat` builds, ascending.
fn file(
    version: u16,
    seat: impl Fn(&World, &str, &[(usize, u16)]) -> chain_tx::consensus::Authorization,
) -> RosterFile {
    let w = world();
    let mut accounts: Vec<GenesisAccount> =
        accounts().iter().map(|(l, ks, weight)| GenesisAccount { auth: seat(&w, l, ks), weight: *weight }).collect();
    accounts.sort_by_key(|a| a.auth.wallet);
    RosterFile { version, tdh_day: N0 - 1, accounts }
}

fn grants() -> RosterFile {
    grants_at(1)
}

/// A v2 file whose grants are each at `version`.
fn grants_at(version: u64) -> RosterFile {
    file(ROSTER_GRANTS, |w, l, ks| w.grant(l, ks, version))
}

fn authorizations() -> RosterFile {
    authorizations_at(1)
}

fn authorizations_at(version: u64) -> RosterFile {
    file(ROSTER_AUTHORIZATIONS, |w, l, ks| w.auth(l, ks, ZERO32, version))
}

#[test]
fn a_v2_file_seats_each_account_by_its_daily_grant() {
    let (v2, v1) = (grants(), authorizations());
    assert!(v2.by_grants() && !v1.by_grants());
    assert_eq!(RosterFile::decode(&v2.encode().unwrap()), Ok(v2.clone()), "v2 round-trips");
    let (mut by_grant, mut by_auth) = (world(), world());
    let a = by_grant.anchor_file(&v2).expect("the grants seat every account");
    let b = by_auth.anchor_file(&v1).expect("v1's authorizations seat the same");
    assert_eq!((a.day, &a.record, &a.entries), (b.day, &b.record, &b.entries), "the same roster");
    assert_eq!(by_grant.s.roots(), by_auth.s.roots(), "and the same state: no signature is kept");
    assert_eq!(a.entries.len(), 6, "every key of every grant");
    for (l, ks, weight) in accounts() {
        let account = address_word(&wallet(l));
        let va = typed::get::<ValidatorAuth, _>(&by_grant.s, &keys::validator_auth(&account)).unwrap();
        assert_eq!((va.keys, va.weight, va.auth_version), (ks.len() as u8, weight, 1), "{l}");
    }
}

#[test]
fn the_network_swapped_is_refused() {
    let bad_sig = Reject::field(codes::BAD_SIGNATURE, 9, 0);
    // A v2 account signed for the chain: its ValidatorAuthorization digest
    // binds NETWORK_ID, not the daily grant's.
    let mut v2 = grants();
    let w = world();
    let (l, ks, _) = &accounts()[1];
    let i = v2.accounts.iter().position(|a| a.auth.wallet == wallet(l)).unwrap();
    v2.accounts[i].auth = w.auth(l, ks, ZERO32, 1);
    assert_eq!(world().anchor_file(&v2), Err(AnchorRefused::Account { index: i, reject: bad_sig }));
    // Its daily signature with the chain's proofs: check 5, the first key.
    let mut proofs = grants();
    let chain = w.auth(l, ks, ZERO32, 1);
    for (k, c) in proofs.accounts[i].auth.keys.iter_mut().zip(&chain.keys) {
        k.pop = c.pop;
    }
    assert_eq!(
        world().anchor_file(&proofs),
        Err(AnchorRefused::Account { index: i, reject: Reject::field(codes::AUTH_POP, 7, 1) })
    );
    // And back: a v1 file of daily grants, and a v1 account with daily
    // proofs under its chain signature.
    let mut v1 = grants();
    v1.version = ROSTER_AUTHORIZATIONS;
    assert_eq!(world().anchor_file(&v1), Err(AnchorRefused::Account { index: 0, reject: bad_sig }));
    let mut daily_proofs = authorizations();
    let daily = w.grant(l, ks, 1);
    for (k, d) in daily_proofs.accounts[i].auth.keys.iter_mut().zip(&daily.keys) {
        k.pop = d.pop;
    }
    assert_eq!(
        world().anchor_file(&daily_proofs),
        Err(AnchorRefused::Account { index: i, reject: Reject::field(codes::AUTH_POP, 7, 1) })
    );
}

#[test]
fn the_anchor_takes_the_files_weight_as_given() {
    // No TDH day is held: the weight is the file's, which the release
    // tooling computed by 8.1's per-wallet rule on tdhDay.
    let mut v2 = grants();
    for (j, a) in v2.accounts.iter_mut().enumerate() {
        a.weight = 77 + j as u64;
    }
    let mut w = world();
    let fixed = w.anchor_file(&v2).unwrap();
    for (j, a) in v2.accounts.iter().enumerate() {
        let account = address_word(&a.auth.wallet);
        let va = typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&account)).unwrap();
        assert_eq!((va.weight, va.weight_day), (77 + j as u64, N0 - 1));
        assert!(fixed.entries.iter().filter(|e| e.account == account).all(|e| e.weight > 0));
    }
    assert_eq!(fixed.record.w, (77..80).sum::<u64>(), "the roster's weight is the file's");
}

#[test]
fn a_v2_file_keeps_v1s_rules() {
    // The file's own rules: ascending wallets, a positive weight, keys, no
    // principal and no limited key; then check 1, a machine group.
    let v2 = grants();
    let mut swapped = v2.clone();
    swapped.accounts.swap(0, 1);
    assert_eq!(world().anchor_file(&swapped), Err(AnchorRefused::File { index: 1 }));
    let mut zero = v2.clone();
    zero.accounts[2].weight = 0;
    assert_eq!(world().anchor_file(&zero), Err(AnchorRefused::File { index: 2 }));
    let mut keyless = v2.clone();
    keyless.accounts[0].auth.keys.clear();
    assert_eq!(world().anchor_file(&keyless), Err(AnchorRefused::File { index: 0 }));
    let mut held = v2.clone();
    held.accounts[1].auth.principal = [1; 32];
    assert_eq!(world().anchor_file(&held), Err(AnchorRefused::File { index: 1 }));
    let mut group = v2.clone();
    group.accounts[1].auth.machine_group = [1; 32];
    assert_eq!(
        world().anchor_file(&group),
        Err(AnchorRefused::Account { index: 1, reject: Reject::field(codes::FIELD_RULE, 6, 0) })
    );
}

#[test]
fn a_v2_account_is_seated_at_its_grants_auth_version_as_is() {
    // A daily grant at authVersion 0 seats its account at 0: check 7 does
    // not apply to a v2 account at the anchor.
    let v2 = grants_at(0);
    let mut w = world();
    w.anchor_file(&v2).expect("grants at authVersion 0 seat every account");
    for (l, ks, _) in accounts() {
        let va = typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&address_word(&wallet(l)))).unwrap();
        assert_eq!((va.auth_version, va.keys), (0, ks.len() as u8), "{l}");
    }
    // A later AUTH must exceed it: at 0 refused at check 7, at 1 applied
    // (a day after the genesis day, the account's weight held).
    let (l, ks, weight) = accounts().swap_remove(1);
    let next_day = (1..).find(|x| w.day(*x) == N0 + 1).unwrap();
    w.tdh_day(N0, &[(wallet(l), weight)]);
    let at_0 = w.auth(l, &ks, ZERO32, 0);
    assert_eq!(w.apply_auth(next_day, &at_0).err(), Some(Reject::field(codes::AUTH_VERSION, 3, 0)));
    let at_1 = w.auth(l, &ks, ZERO32, 1);
    w.apply_auth(next_day, &at_1).expect("authVersion 1 exceeds the grant's 0");
    let va = typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&address_word(&wallet(l)))).unwrap();
    assert_eq!(va.auth_version, 1);
    // At a later version the grant's stands too: 5 seats 5, and a later
    // AUTH at 5 is refused.
    let mut w = world();
    w.anchor_file(&grants_at(5)).unwrap();
    w.tdh_day(N0, &[(wallet(l), weight)]);
    let at_5 = w.auth(l, &ks, ZERO32, 5);
    assert_eq!(w.apply_auth(next_day, &at_5).err(), Some(Reject::field(codes::AUTH_VERSION, 3, 0)));
    w.apply_auth(next_day, &w.auth(l, &ks, ZERO32, 6)).expect("6 exceeds 5");
}

#[test]
fn a_v1_account_keeps_check_7() {
    // A v1 file is unchanged: its authorization at authVersion 0 is
    // refused at check 7, its first account first.
    assert_eq!(
        world().anchor_file(&authorizations_at(0)),
        Err(AnchorRefused::Account { index: 0, reject: Reject::field(codes::AUTH_VERSION, 3, 0) })
    );
    world().anchor_file(&authorizations_at(1)).expect("and at 1 seated");
}

#[test]
fn the_files_tdh_day_is_before_the_genesis_day() {
    // Entry 0's day is N0: a tdhDay of N0 or later is refused, v1 or v2,
    // before any account is read; N0 - 1 is the latest accepted.
    assert_eq!(world().day(0), N0);
    for base in [grants(), authorizations()] {
        for (tdh_day, ok) in [(N0 - 1, true), (N0 - 400, true), (N0, false), (N0 + 1, false), (u32::MAX, false)] {
            let f = RosterFile { tdh_day, ..base.clone() };
            let got = world().anchor_file(&f);
            if ok {
                assert!(got.is_ok(), "v{} at {tdh_day}: {got:?}", f.version);
            } else {
                assert_eq!(got, Err(AnchorRefused::TdhDay { tdh_day, genesis_day: N0 }), "v{}", f.version);
            }
        }
    }
    // A file that also breaks its own rules is refused for its day first,
    // as the reference's anchor_roster and check_roster check it.
    let mut both = grants();
    both.tdh_day = N0;
    both.accounts.swap(0, 1);
    assert_eq!(world().anchor_file(&both), Err(AnchorRefused::TdhDay { tdh_day: N0, genesis_day: N0 }));
    both.tdh_day = N0 - 1;
    assert_eq!(world().anchor_file(&both), Err(AnchorRefused::File { index: 1 }));
}

#[test]
fn a_file_of_another_version_is_refused() {
    // decode refuses any version but 1 and 2; the anchor does too, for a
    // file built by hand: not seated under the chain's digests as v1. Its
    // version is refused before anything else is read.
    for version in [0, 3, 0x4116, u16::MAX] {
        for base in [grants(), authorizations()] {
            let f = RosterFile { version, ..base };
            let mut w = world();
            let before = w.s.roots();
            assert_eq!(w.anchor_file(&f), Err(AnchorRefused::Version { version }), "version {version}");
            assert_eq!(w.s.roots(), before, "version {version}: nothing written");
            let late = RosterFile { tdh_day: N0, ..f };
            assert_eq!(world().anchor_file(&late), Err(AnchorRefused::Version { version }), "before tdhDay");
        }
    }
}

/// 8.genesisGrantRoster of the chain spec's vectors, as chain-tx pins them.
fn grant_roster_vector() -> serde_json::Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap();
    v["8"]["genesisGrantRoster"].clone()
}

fn file_of(v: &serde_json::Value) -> RosterFile {
    RosterFile::decode(&chain_tx::hash::unhex(v.as_str().unwrap()).unwrap()).unwrap()
}

fn num(v: &serde_json::Value) -> u64 {
    u64::try_from(common::int(v)).unwrap()
}

#[test]
fn the_genesis_grant_roster_rulings_vector() {
    // 8.1's v2 rulings in `genesisGrantRoster`, on the
    // vectors' network and log rules, real secp256k1 and BLS:
    // - authVersionZero: a v2 file whose d2 grant is at authVersion 0 seats
    //   it at 0; on day N0 + 1 a chain authorization at 0 is refused
    //   (0x2C14, field 3), and one at 1 accepted;
    // - tdhDayAtGenesis: a file at tdhDay N0 is refused, at N0 - 1 seated;
    // - dailyGrantsInV1: the daily grants in a RosterFile v1 fail its chain
    //   signature check, at the first account (0x0201, field 9).
    use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
    let g = grant_roster_vector();
    let vworld = || World::new(&log_rules(NETWORK_ID_VALIDATOR_2), test_keys());
    let z = &g["authVersionZero"];
    let f = file_of(&z["file"]);
    assert_eq!((f.version, f.tdh_day), (ROSTER_GRANTS, N0 - 1));
    let mut w = vworld();
    let d2 = f.accounts.iter().find(|a| a.auth.wallet == wallet("d2")).expect("d2's grant");
    assert_eq!((d2.auth.auth_version, d2.auth.keys[0].pubkey), (0, w.keys[2].pubkey), "d2 at 0, test key 2");
    w.anchor_file(&f).expect("a grant at authVersion 0 is seated");
    let va = typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&address_word(&wallet("d2")))).unwrap();
    assert_eq!(va.auth_version, num(&z["seatedAuthVersion"]));
    assert_eq!(va.auth_version, 0);
    let weights: Vec<([u8; 20], u64)> = f.accounts.iter().map(|a| (a.auth.wallet, a.weight)).collect();
    w.tdh_day(N0, &weights);
    let slot = num(&z["atSlot"]);
    assert_eq!(w.day(slot), N0 + 1);
    let at_0 = w.auth("d2", &[(2, 1)], ZERO32, 0);
    let r = w.apply_auth(slot, &at_0).expect_err("a chain authorization at 0");
    let want = &z["chainAuthAt0"];
    assert_eq!((u64::from(r.code), u64::from(r.detail)), (num(&want["code"]), num(&want["detail"])));
    assert_eq!(r, Reject::field(codes::AUTH_VERSION, 3, 0));
    assert_eq!(z["chainAuthAt1"].as_str(), Some("accepted"));
    let at_1 = w.auth("d2", &[(2, 1)], ZERO32, 1);
    w.apply_auth(slot, &at_1).expect("a chain authorization at 1");
    // The roster's day.
    let t = &g["tdhDayAtGenesis"];
    let f = file_of(&t["file"]);
    assert_eq!((f.version, f.tdh_day, t["anchor"].as_str()), (ROSTER_GRANTS, N0, Some("refused")));
    assert_eq!((t["tooling"][0][0].as_str(), num(&t["tooling"][0][1])), (Some("tdhDay not before the genesis day"), 0));
    assert_eq!(vworld().anchor_file(&f), Err(AnchorRefused::TdhDay { tdh_day: N0, genesis_day: N0 }));
    let accepted = RosterFile { tdh_day: num(&t["acceptedAt"]) as u32, ..f };
    assert_eq!(accepted.tdh_day, N0 - 1);
    vworld().anchor_file(&accepted).expect("tdhDay N0 - 1 is seated");
    // Daily grants in a v1 file.
    let d = &g["dailyGrantsInV1"];
    let f = file_of(&d["file"]);
    assert_eq!(f.version, ROSTER_AUTHORIZATIONS);
    assert_eq!((d["tooling"][0][0].as_str(), num(&d["tooling"][0][1])), (Some("a bad signature"), 1));
    let bad_sig = Reject::field(codes::BAD_SIGNATURE, 9, 0);
    assert_eq!(
        (u64::from(bad_sig.code), u64::from(bad_sig.detail)),
        (num(&d["anchor"]["code"]), num(&d["anchor"]["detail"]))
    );
    assert_eq!(vworld().anchor_file(&f), Err(AnchorRefused::Account { index: 0, reject: bad_sig }));
}

// ------------------------------------------------- the registry domain

/// A devnet daily family's registry domain, P53 §3.1's form over another
/// family's name (`commit::network::registry_domain`).
fn devnet_domain() -> B32 {
    Abi::tagged("6529.RegistryDomain.v1").bytes32(&keccak256(b"6529-validator-devnet")).hash()
}

fn main_domain() -> B32 {
    chain_tx::consensus::registry_domain()
}

/// A v2 file of daily grants signed and proven in the family of `domain`.
fn grants_in(domain: &B32) -> RosterFile {
    file(ROSTER_GRANTS, |w, l, ks| w.grant_in(l, ks, 1, domain))
}

/// A v1 file of chain authorizations signed in the family of `domain`.
fn authorizations_in(domain: &B32) -> RosterFile {
    file(ROSTER_AUTHORIZATIONS, |w, l, ks| w.auth_in(l, ks, ZERO32, 1, domain))
}

#[test]
fn a_devnet_files_grants_are_verified_in_its_family() {
    // The anchor verifies a file in the family its release configures: a
    // devnet's grants, signed and proven in its own domain, seat the same
    // roster and state as the main network's grants do in the main
    // domain. The domain reaches no state.
    let (dev, main) = (devnet_domain(), main_domain());
    assert_ne!(dev, main);
    let (mut on_dev, mut on_main) = (world(), world());
    let a = on_dev.anchor_file_in(&grants_in(&dev), &dev).expect("a devnet's grants in its own domain");
    let b = on_main.anchor_file_in(&grants(), &main).expect("the main grants in the main domain");
    assert_eq!((a.day, &a.record, &a.entries), (b.day, &b.record, &b.entries), "the same roster");
    assert_eq!(on_dev.s.roots(), on_main.s.roots(), "and the same state");
    // A v1 file's chain authorizations take it too (rc.17's item 11, 8.1
    //), on the chain's NETWORK_ID: the main family's
    // under a devnet's domain, and a devnet's under the main one, are
    // refused at the first account's check 4; a devnet's own, signed in
    // its family, seat what the main file seats in the main domain. rc.16
    // took the main salt whatever the domain.
    let bad_sig = AnchorRefused::Account { index: 0, reject: Reject::field(codes::BAD_SIGNATURE, 9, 0) };
    assert_eq!(world().anchor_file_in(&authorizations(), &dev), Err(bad_sig));
    assert_eq!(world().anchor_file_in(&authorizations_in(&dev), &main), Err(bad_sig));
    let (mut v1_dev, mut v1_main) = (world(), world());
    v1_dev.anchor_file_in(&authorizations_in(&dev), &dev).expect("a devnet's v1 file in its own family");
    v1_main.anchor_file_in(&authorizations(), &main).expect("the main v1 file in the main family");
    assert_eq!(v1_dev.s.roots(), v1_main.s.roots(), "the same state");
    assert_eq!(v1_dev.s.roots(), on_main.s.roots(), "as v2's grants seat");
}

#[test]
fn a_grant_in_another_family_is_refused() {
    let (dev, main) = (devnet_domain(), main_domain());
    let bad_sig = Reject::field(codes::BAD_SIGNATURE, 9, 0);
    // Both ways at check 4: a devnet's grants under the main domain, and
    // the main grants under a devnet's.
    assert_eq!(
        world().anchor_file_in(&grants_in(&dev), &main),
        Err(AnchorRefused::Account { index: 0, reject: bad_sig })
    );
    assert_eq!(world().anchor_file_in(&grants(), &dev), Err(AnchorRefused::Account { index: 0, reject: bad_sig }));
    // The signature in the family and the proofs in another, both ways:
    // check 5, the first key. The signature covers the keys, not their
    // proofs, so it stands.
    let bad_pop = Reject::field(codes::AUTH_POP, 7, 1);
    for (sig, pops) in [(dev, main), (main, dev)] {
        let mut mixed = grants_in(&sig);
        for (a, p) in mixed.accounts.iter_mut().zip(&grants_in(&pops).accounts) {
            for (k, q) in a.auth.keys.iter_mut().zip(&p.auth.keys) {
                k.pop = q.pop;
            }
        }
        assert_eq!(world().anchor_file_in(&mixed, &sig), Err(AnchorRefused::Account { index: 0, reject: bad_pop }));
    }
}

/// The chain's ValidatorAuthorization digest under the salt `domain`, as
/// `Authorization::digest` builds it (8.1): for an authorization of no
/// limited key.
fn chain_digest_under(it: &chain_tx::consensus::Authorization, nid: &B32, domain: &B32) -> B32 {
    use chain_tx::schema::Value;
    assert!(it.limited_key.is_none());
    let keys = it
        .keys
        .iter()
        .map(|k| Value::Struct(vec![Value::Bytes(k.pubkey.to_vec()), Value::Uint(k.share.into())]))
        .collect();
    let message = Value::Struct(vec![
        Value::Str(chain_tx::consensus::PURPOSE.into()),
        Value::Bytes(it.wallet.to_vec()),
        Value::Uint(it.auth_version.into()),
        Value::Uint(it.ref_block_number.into()),
        Value::b32(&it.ref_block_hash),
        Value::List(keys),
        Value::b32(nid),
        Value::b32(&it.principal),
        Value::b32(&it.machine_group),
        Value::List(vec![]),
    ]);
    let h = chain_tx::consensus::registry().hash_struct("ValidatorAuthorization", &message).unwrap();
    keccak256_parts(&[&[0x19, 0x01], &chain_tx::consensus::auth_domain_separator(domain), &h])
}

#[test]
fn a_chain_authorization_takes_the_configured_familys_salt() {
    // rc.17's item 11 (8.1): on a devnet whose release
    // configures its family's domain, a block's AUTH kind 1 signed in that
    // family's salt with the devnet's NETWORK_ID applies, under the start
    // check's token; signed in the main salt it is refused at check 4
    // (0x0201, field 9), by a block and by a pool's checks alike. rc.16
    // took the main salt here and refused the family's.
    let (dev, nid) = (devnet_domain(), chain_tx::ids::network_id_p28_devnet());
    let mut w = World::new(&log_rules(nid), test_keys());
    w.anchor_file_in(&grants_in(&dev), &dev).expect("the devnet's grants");
    assert_eq!((*w.domain.domain(), w.registry_domain), (dev, dev), "the start check's token, the devnet's");
    let (l, ks, weight) = accounts().swap_remove(1);
    let next_day = (1..).find(|x| w.day(*x) == N0 + 1).unwrap();
    w.tdh_day(N0, &[(wallet(l), weight)]);
    let family_salt = w.auth(l, &ks, ZERO32, 2);
    assert_eq!(chain_digest_under(&family_salt, &nid, &dev), family_salt.digest(&nid, &dev), "the digest rebuilt");
    let mut main_salt = family_salt.clone();
    main_salt.wallet_signature = wallet_key(l).sign(&chain_digest_under(&main_salt, &nid, &main_domain()));
    assert_ne!(family_salt.wallet_signature, main_salt.wallet_signature);
    let bad_sig = Reject::field(codes::BAD_SIGNATURE, 9, 0);
    assert_eq!(w.check_signatures(next_day, &main_salt, None), Err(bad_sig), "a pool's checks");
    assert_eq!(w.apply_auth(next_day, &main_salt).err(), Some(bad_sig));
    w.check_signatures(next_day, &family_salt, None).expect("a pool's checks pass it");
    w.apply_auth(next_day, &family_salt).expect("the family's salt with the devnet's NETWORK_ID");
    // On the main network the configured family is the main one, so a
    // chain authorization is signed as in rc.16: the main network's bytes
    // do not move.
    let mut m = world();
    m.anchor_file(&grants()).unwrap();
    assert_eq!(*m.domain.domain(), main_domain());
    m.tdh_day(N0, &[(wallet(l), weight)]);
    let on_main = m.auth(l, &ks, ZERO32, 2);
    let main_nid = NETWORK_ID_CHAIN_1;
    assert_eq!(on_main.digest(&main_nid, &main_domain()), chain_digest_under(&on_main, &main_nid, &main_domain()));
    let next_day = (1..).find(|x| m.day(*x) == N0 + 1).unwrap();
    m.apply_auth(next_day, &on_main).expect("the main salt on the main network");
}

#[test]
fn the_start_check_verifies_the_configured_domain() {
    // A node's start check (`verify_genesis_grants`, 8.1 in
    // draft A, the reference's `start_check_roster`): check 4 of the first
    // account alone, v1 or v2, under the configured domain, reading no
    // state. Its token is the domain it was given. Under another family's
    // domain each file is refused at the first account's signature
    // (0x0201, field 9).
    let (dev, main, nid) = (devnet_domain(), main_domain(), NETWORK_ID_CHAIN_1);
    let bad_sig = AnchorRefused::Account { index: 0, reject: Reject::field(codes::BAD_SIGNATURE, 9, 0) };
    let files = [(grants(), main, dev), (grants_in(&dev), dev, main)];
    let v1 = [(authorizations(), main, dev), (authorizations_in(&dev), dev, main)];
    for (file, own, other) in files.into_iter().chain(v1) {
        let token = start_check(&file, &nid, &own).expect("its own family");
        assert_eq!(*token.domain(), own, "v{}", file.version);
        assert_eq!(start_check(&file, &nid, &other), Err(bad_sig), "v{}", file.version);
    }
    // A v1 account's chain authorization binds the NETWORK_ID too; a v2
    // account's grant binds none.
    let other_net = chain_tx::ids::network_id_p28_devnet();
    assert_eq!(start_check(&authorizations(), &other_net, &main), Err(bad_sig));
    assert!(start_check(&grants(), &other_net, &main).is_ok());
    // The first account alone: a later account's bad signature passes the
    // start check, and the anchor refuses it at that account.
    let mut later = grants();
    later.accounts[2].auth.wallet_signature = later.accounts[1].auth.wallet_signature;
    assert!(start_check(&later, &nid, &main).is_ok());
    assert_eq!(
        world().anchor_file(&later),
        Err(AnchorRefused::Account { index: 2, reject: Reject::field(codes::BAD_SIGNATURE, 9, 0) })
    );
    // A file of no account, v1 or v2, refused by the start check and the
    // anchor alike, and a version other than 1 or 2 by the start check.
    for base in [grants(), authorizations()] {
        let empty = RosterFile { accounts: vec![], ..base.clone() };
        assert_eq!(start_check(&empty, &nid, &main), Err(AnchorRefused::EMPTY), "v{}", base.version);
        assert_eq!(world().anchor_file(&empty), Err(AnchorRefused::EMPTY), "v{}", base.version);
        for version in [0u16, 3, u16::MAX] {
            let mut raw = base.encode().unwrap();
            raw[2..4].copy_from_slice(&version.to_be_bytes());
            let unknown = AnchorRefused::Roster { reject: Reject::new(codes::UNKNOWN_SCHEMA) };
            assert_eq!(start_check_on(&[("roster", &raw[..])], &nid, &main, None), Err(unknown), "{version}");
        }
    }
}

/// A node's start check on the genesis `files`, pinned by `pin` or by
/// their own root.
fn start_check_on(
    files: &[(&str, &[u8])],
    nid: &B32,
    domain: &B32,
    pin: Option<auth::GenesisPin>,
) -> Result<auth::VerifiedRegistryDomain, AnchorRefused> {
    let own = auth::GenesisPin::FilesRoot(chain_state::anchor::genesis_files_root(files).unwrap());
    auth::verify_genesis_grants(files, nid, domain, pin.unwrap_or(own)).map(|g| g.domain)
}

#[test]
fn the_start_check_holds_the_files_to_their_pin() {
    // The start check binds its file (8.1, the review's Low on draft B):
    // the genesis files against the release's pinned genesis files root on
    // a fresh start, or on a restart the chain's genesisMix, the anchor
    // mix of that root, before any signature. A token proves the domain
    // for this chain's genesis, not for some file.
    use auth::GenesisPin::{FilesRoot, Mix};
    use chain_exec::consensus::randao::anchor_mix;
    let (main, nid) = (main_domain(), NETWORK_ID_CHAIN_1);
    let (roster, schedule) = (grants().encode().unwrap(), b"the release's schedule file".to_vec());
    let files = [("roster", &roster[..]), ("schedule", &schedule[..])];
    let root = chain_state::anchor::genesis_files_root(&files).unwrap();
    let mix = anchor_mix(&nid, &root);
    for pin in [FilesRoot(root), Mix(mix)] {
        assert_eq!(start_check_on(&files, &nid, &main, Some(pin)).map(|t| *t.domain()), Ok(main), "{pin:?}");
    }
    // A one-account file whose grant is signed in the domain passes on its
    // own root, and is refused on the chain's pins before its signature.
    let w = world();
    let own = RosterFile {
        version: ROSTER_GRANTS,
        tdh_day: N0 - 1,
        accounts: vec![GenesisAccount { auth: w.grant("gg9", &[(6, 1)], 1), weight: 1 }],
    };
    let own_roster = own.encode().unwrap();
    let forged = [("roster", &own_roster[..]), ("schedule", &schedule[..])];
    assert!(start_check_on(&forged, &nid, &main, None).is_ok(), "its signature is good");
    for pin in [FilesRoot(root), Mix(mix)] {
        assert_eq!(start_check_on(&forged, &nid, &main, Some(pin)), Err(AnchorRefused::NOT_GENESIS), "{pin:?}");
    }
    // The wrong mix: another network's, of the right root.
    let other = anchor_mix(&chain_tx::ids::network_id_p28_devnet(), &root);
    assert_eq!(start_check_on(&files, &nid, &main, Some(Mix(other))), Err(AnchorRefused::NOT_GENESIS));
    // The right root, a roster byte changed: its last account's weight,
    // which no signature covers.
    let mut changed = roster.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(RosterFile::decode(&changed).unwrap().accounts.len(), 3, "it still decodes");
    let altered = [("roster", &changed[..]), ("schedule", &schedule[..])];
    assert_eq!(start_check_on(&altered, &nid, &main, Some(FilesRoot(root))), Err(AnchorRefused::NOT_GENESIS));
    // Before any signature: a bad first signature under another pin is
    // refused on the pin.
    let mut bad = grants();
    bad.accounts[0].auth.wallet_signature = bad.accounts[1].auth.wallet_signature;
    let bad_roster = bad.encode().unwrap();
    let bad_files = [("roster", &bad_roster[..]), ("schedule", &schedule[..])];
    assert_eq!(start_check_on(&bad_files, &nid, &main, Some(FilesRoot(root))), Err(AnchorRefused::NOT_GENESIS));
    let bad_sig = AnchorRefused::Account { index: 0, reject: Reject::field(codes::BAD_SIGNATURE, 9, 0) };
    assert_eq!(start_check_on(&bad_files, &nid, &main, None), Err(bad_sig), "on its own root, its signature");
    // Files with no roster file: 0x2C27 field 1, before the root, whatever
    // the pin.
    let none = [("schedule", &schedule[..])];
    let missing = auth::verify_genesis_grants(&none, &nid, &main, FilesRoot(root));
    assert_eq!(missing.as_ref().err().and_then(|r| r.code_field()), Some((codes::GENESIS_FILES, 1)));
    assert_eq!(missing, Err(AnchorRefused::NO_ROSTER));
    // The codes and fields: 0x2C27 at 2 for the binding, check 4's at 9.
    assert_eq!(AnchorRefused::NOT_GENESIS.code_field(), Some((codes::GENESIS_FILES, 2)));
    assert_eq!(AnchorRefused::EMPTY.code_field(), Some((codes::GENESIS_FILES, 3)));
    assert_eq!(bad_sig.code_field(), Some((codes::BAD_SIGNATURE, 9)));
    assert_eq!(AnchorRefused::File { index: 1 }.code_field(), None);
}

#[test]
fn the_start_check_gives_the_genesis_seats() {
    // Beside the token, the start check gives the pinned roster's seats
    // (`GenesisSeats`), which rule version 2's activation takes: each
    // account in file order, its account word, the wallet's address word
    // for the zero principal every genesis account has, with its entry's
    // refBlockNumber and authVersion, from the bytes it pinned, v1 or v2.
    let (main, nid) = (main_domain(), NETWORK_ID_CHAIN_1);
    for mut file in [grants(), authorizations()] {
        // Account 1's block, 23,990,000, under its signature, a grant's or
        // an authorization's.
        let w = world();
        let (l, ks, _) = accounts().into_iter().find(|(l, _, _)| wallet(l) == file.accounts[1].auth.wallet).unwrap();
        let mut it = if file.by_grants() { w.grant(l, &ks, 4) } else { w.auth(l, &ks, ZERO32, 4) };
        it.ref_block_number = 23_990_000;
        let key = wallet_key(l);
        it.wallet_signature = if file.by_grants() {
            key.sign(&it.grant_digest(&main).unwrap())
        } else {
            key.sign(&it.digest(&nid, &main))
        };
        file.accounts[1].auth = it;
        let roster = file.encode().unwrap();
        let files = [("roster", &roster[..])];
        let root = chain_state::anchor::genesis_files_root(&files).unwrap();
        let got = auth::verify_genesis_grants(&files, &nid, &main, auth::GenesisPin::FilesRoot(root)).unwrap();
        let want: Vec<(B32, u64, u64)> = file
            .accounts
            .iter()
            .map(|a| (address_word(&a.auth.wallet), a.auth.ref_block_number, a.auth.auth_version))
            .collect();
        assert_eq!(got.seats.seats(), &want[..], "v{}", file.version);
        assert_eq!(
            want.iter().map(|s| (s.1, s.2)).collect::<Vec<_>>(),
            [(24_000_000, 1), (23_990_000, 4), (24_000_000, 1)]
        );
        assert_eq!(*got.domain.domain(), main);
        world().anchor_file(&file).expect("the file seats");
    }
}

#[test]
fn no_genesis_authorization_has_a_principal_a_limited_key_or_no_key() {
    // 8.1 (the draft rules): "No
    // principal exists at the anchor, so every authorization has
    // `principal` zero, names at least one key and has no limited key."
    // The anchor refuses a file that breaks it, v1 or v2, at the
    // account's place and before any signature (`RosterFile::check`), as
    // the reference's anchor_roster asserts and the tooling refuses it.
    // The start check checks the first account's signature alone and
    // seats each entry by its wallet's address word, check 6's account:
    // a principal in a file, which no anchor applies, names no seat.
    let limited = chain_tx::ops::CapabilityGrant {
        grantee_kind: 0,
        grantee: ZERO32,
        grantee_key_type: 0,
        grantee_public_key: Vec::new(),
        ops: Vec::new(),
        flags: 1,
        scopes: Vec::new(),
        budgets: Vec::new(),
        not_before: 0,
        expires_at: 0,
        accept_mode: 0,
    };
    let (main, nid) = (main_domain(), NETWORK_ID_CHAIN_1);
    for base in [authorizations(), grants()] {
        let v = base.version;
        let mut held = base.clone();
        held.accounts[1].auth.principal = [1; 32];
        let mut keyless = base.clone();
        keyless.accounts[1].auth.keys.clear();
        let mut with_limited = base.clone();
        with_limited.accounts[1].auth.limited_key = Some(limited.clone());
        assert!(with_limited.accounts[1].auth.limited().is_some());
        for (what, f) in [("a principal", &held), ("no key", &keyless), ("a limited key", &with_limited)] {
            assert_eq!(world().anchor_file(f), Err(AnchorRefused::File { index: 1 }), "v{v}: {what}");
        }
        world().anchor_file(&base).expect("the file as built seats");
        let roster = held.encode().unwrap();
        let files = [("roster", &roster[..])];
        let root = chain_state::anchor::genesis_files_root(&files).unwrap();
        let got = auth::verify_genesis_grants(&files, &nid, &main, auth::GenesisPin::FilesRoot(root)).unwrap();
        assert_eq!(got.seats.seats()[1].0, address_word(&held.accounts[1].auth.wallet), "v{v}");
    }
}

#[test]
fn the_wrong_domain_and_empty_roster_vectors() {
    // 8.genesisGrantRoster, on the vectors' network:
    // - wrongDomain: under another family's registryDomain, the v2 file
    //   and the v1 file of the same accounts each fail a node's start
    //   check and the anchor at the first account's signature (0x0201,
    //   field 9); under the configured domain the start check passes and
    //   writes nothing, and the anchor seats the file;
    // - emptyRoster: a v2 and a v1 file of no account, refused by the
    //   anchor and the start check (and by the tooling, "no accounts").
    use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
    let g = grant_roster_vector();
    let vworld = || World::new(&log_rules(NETWORK_ID_VALIDATOR_2), test_keys());
    let b32 = |v: &serde_json::Value| chain_tx::hash::unhex32(v.as_str().unwrap()).unwrap();
    let wd = &g["wrongDomain"];
    let (configured, other) = (b32(&wd["configured"]), b32(&wd["registryDomain"]));
    assert_eq!(configured, main_domain());
    let family = wd["family"].as_str().unwrap();
    assert_eq!(other, Abi::tagged("6529.RegistryDomain.v1").bytes32(&keccak256(family.as_bytes())).hash());
    assert_eq!(other, devnet_domain());
    let refusal = |r: AnchorRefused| match r {
        AnchorRefused::Account { index: 0, reject } => (u64::from(reject.code), u64::from(reject.detail)),
        other => panic!("{other:?}"),
    };
    for (kind, version) in [("v2", ROSTER_GRANTS), ("v1", ROSTER_AUTHORIZATIONS)] {
        let x = &wd[kind];
        let f = file_of(&x["file"]);
        assert_eq!(f.version, version, "{kind}");
        let want = |step: &str| (num(&x[step]["code"]), num(&x[step]["detail"]));
        let start = start_check(&f, &NETWORK_ID_VALIDATOR_2, &other).unwrap_err();
        assert_eq!(refusal(start), want("startCheck"), "{kind}: the start check");
        let anchored = vworld().anchor_file_in(&f, &other).unwrap_err();
        assert_eq!(refusal(anchored), want("anchor"), "{kind}: the anchor");
        let token = start_check(&f, &NETWORK_ID_VALIDATOR_2, &configured).expect("configured");
        assert_eq!(*token.domain(), configured, "{kind}");
        vworld().anchor_file_in(&f, &configured).expect("the anchor under the configured domain");
    }
    let e = &g["emptyRoster"];
    for (kind, version) in [("v2", ROSTER_GRANTS), ("v1", ROSTER_AUTHORIZATIONS)] {
        let x = &e[kind];
        let f = file_of(&x["file"]);
        assert_eq!((f.version, f.accounts.len()), (version, 0), "{kind}");
        assert_eq!((x["tooling"][0][0].as_str(), num(&x["tooling"][0][1])), (Some("no accounts"), 0), "{kind}");
        // The start check: 0x2C27 GENESIS_FILES, field 3; the anchor too.
        let sc = &x["startCheck"];
        let got = start_check(&f, &NETWORK_ID_VALIDATOR_2, &configured).unwrap_err();
        let (code, field) = got.code_field().unwrap();
        assert_eq!((u64::from(code), u64::from(field) << 16), (num(&sc["code"]), num(&sc["detail"])), "{kind}");
        assert_eq!(got, AnchorRefused::EMPTY, "{kind}");
        assert_eq!(x["anchor"].as_str(), Some("refused"), "{kind}");
        assert_eq!(vworld().anchor_file(&f), Err(AnchorRefused::EMPTY), "{kind}");
    }
}

#[test]
fn the_registry_domain_vectors_kind_1() {
    // 8.grantJoin.registryDomain, its kind 1 (rc.17's
    // item 11): a devnet whose release configures family
    // "6529-validator-devnet", its anchor the reference's three grants
    // signed and proven in that family. A kind 1 by c1 at slot 1, rule
    // version 1, signed in the family's salt, applies: its account,
    // weight, named key and work are the vector's. The same item signed
    // in the main salt fails check 4 (0x0201, field 9). Its kind 2 is
    // item 9's.
    use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
    let v = {
        let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
        let all: serde_json::Value =
            serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap();
        all["8"]["grantJoin"]["registryDomain"].clone()
    };
    let dev = chain_tx::hash::unhex32(v["registryDomain"].as_str().unwrap()).unwrap();
    assert_eq!((v["family"].as_str(), dev), (Some("6529-validator-devnet"), devnet_domain()));
    let mut w = World::new(&log_rules(NETWORK_ID_VALIDATOR_2), test_keys());
    // The anchor: the reference's grants (`vectors_consensus.GRANTS`), in
    // the devnet's family.
    let grants = [("d1", vec![(0, 6_000), (1, 4_000)], 500), ("d2", vec![(2, 1)], 300), ("d3", vec![(3, 1)], 200)];
    let mut accounts: Vec<GenesisAccount> = grants
        .iter()
        .map(|(l, ks, weight)| GenesisAccount { auth: w.grant_in(l, ks, 1, &dev), weight: *weight })
        .collect();
    accounts.sort_by_key(|a| a.auth.wallet);
    let file = RosterFile { version: ROSTER_GRANTS, tdh_day: N0 - 1, accounts };
    w.anchor_file_in(&file, &dev).expect("the devnet's anchor");
    let weights =
        [("d1", 500), ("d2", 300), ("d3", 200), ("c1", 150), ("n1", 100), ("n2", 100), ("n3", 100), ("n4", 100)];
    let weights: Vec<([u8; 20], u64)> = weights.iter().map(|(l, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &weights);
    let k1 = &v["kind1"];
    let slot = num(&k1["slot"]);
    let main = w.auth_in("c1", &[(4, 1)], ZERO32, 1, &main_domain());
    let r = w.clone().apply_auth(slot, &main).expect_err("the main salt");
    let want = &k1["mainDomain"];
    assert_eq!((u64::from(r.code), u64::from(r.detail)), (num(&want["code"]), num(&want["detail"])));
    assert_eq!(r, Reject::field(codes::BAD_SIGNATURE, num(&want["field"]) as u32, 0));
    let got = w.apply_auth(slot, &w.auth("c1", &[(4, 1)], ZERO32, 1)).expect("the family's salt");
    let x = &k1["result"];
    let b32 = |v: &serde_json::Value| chain_tx::hash::unhex32(v.as_str().unwrap()).unwrap();
    assert_eq!((got.account, got.weight), (b32(&x["account"]), num(&x["weight"])));
    let named: Vec<B32> = x["named"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!((got.named.clone(), got.dropped.len()), (named, 0));
    let work = &x["work"];
    assert_eq!(
        (got.work.reads, got.work.writes, got.work.cap_wallets, got.work.ru),
        (num(&work["reads"]), num(&work["writes"]), num(&work["capWallets"]), num(&work["ru"]))
    );
}

#[test]
fn the_unbound_roster_vector() {
    // 8.genesisGrantRoster.unboundRoster: a roster file
    // whose first account's signature verifies alone under the configured
    // domain, its files not the release's genesis. The start check passes
    // it on its own root and refuses it, 0x2C27 GENESIS_FILES field 2,
    // before any signature: on a fresh start, the release's pinned root
    // another, and on a restart, against the chain's genesisMix, the
    // anchor's mix of NETWORK_ID and the pinned root (the draft rules lines
    // 37449-37450 and 41395; `randao::anchor_mix`, which the
    // anchor writes through chain_state::randao::anchor). Without the
    // roster file it refuses with field 1.
    use auth::GenesisPin::{FilesRoot, Mix};
    use chain_exec::consensus::randao::anchor_mix;
    use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
    let u = &grant_roster_vector()["unboundRoster"];
    let b32 = |v: &serde_json::Value| chain_tx::hash::unhex32(v.as_str().unwrap()).unwrap();
    let code_detail = |r: AnchorRefused| r.code_field().map(|(c, f)| (u64::from(c), u64::from(f) << 16));
    let want = |v: &serde_json::Value| Some((num(&v["code"]), num(&v["detail"])));
    let raw = chain_tx::hash::unhex(u["file"].as_str().unwrap()).unwrap();
    // The release's files, as the reference's `files(f)`: the roster and
    // the schedule file of the vectors' world's entry 0.
    let world = World::new(&log_rules(NETWORK_ID_VALIDATOR_2), test_keys());
    let schedule = chain_tx::schedule::encode_schedule_file(&world.sched.entries()[..1]).unwrap();
    let files = [("roster", &raw[..]), ("schedule", &schedule[..])];
    let root = chain_state::anchor::genesis_files_root(&files).unwrap();
    assert_eq!(root, b32(&u["filesRoot"]));
    let (pinned, nid, main) = (b32(&u["pinnedRoot"]), NETWORK_ID_VALIDATOR_2, main_domain());
    assert_ne!(root, pinned);
    assert_eq!(u["signatureAlone"].as_str(), Some("passes"));
    assert!(start_check_on(&files, &nid, &main, Some(FilesRoot(root))).is_ok(), "its signature alone");
    let fresh = start_check_on(&files, &nid, &main, Some(FilesRoot(pinned))).unwrap_err();
    assert_eq!(code_detail(fresh), want(&u["refused"]["freshStart"]));
    let restart = start_check_on(&files, &nid, &main, Some(Mix(anchor_mix(&nid, &pinned)))).unwrap_err();
    assert_eq!(code_detail(restart), want(&u["refused"]["restart"]));
    assert_eq!((fresh, restart), (AnchorRefused::NOT_GENESIS, AnchorRefused::NOT_GENESIS));
    let none: [(&str, &[u8]); 0] = [];
    let missing = auth::verify_genesis_grants(&none, &nid, &main, FilesRoot(pinned)).unwrap_err();
    assert_eq!(code_detail(missing), want(&u["noRosterFile"]));
}
