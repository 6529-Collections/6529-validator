//! The genesis tools against CHAIN-SPEC's vectors, and each refusal.
//!
//! Test wallets are chain-tx's (`Wallet::from_seed`, whose secret is the
//! seed's keccak256, as the reference's), and test validator key i is IETF
//! KeyGen over `keccak256("P61 test validator key i")` (P61 appendix A),
//! with real BLS through the keys crate.

use super::*;
use crate::spec_vectors::{b32, bytes, network_id, vectors, KeysBls};
use chain_tx::consensus::AuthKey;
use chain_tx::hash::keccak256;
use chain_tx::ops::CapabilityGrant;
use chain_tx::testing::Wallet;
use serde_json::Value as Json;

/// The main family's registry domain, the one these tests' chain
/// authorizations are signed in.
fn rd() -> B32 {
    chain_tx::consensus::registry_domain()
}

fn bls_key(i: u32) -> keys::bls::SecretKey {
    keys::bls::SecretKey::from_ikm(&keccak256(format!("P61 test validator key {i}").as_bytes())).unwrap()
}

fn key(nid: &B32, i: u32, share: u16, wallet: &[u8; 20]) -> AuthKey {
    let sk = bls_key(i);
    AuthKey {
        pubkey: sk.public_key().to_bytes(),
        share,
        pop: sk.sign_chain_pop(nid, &keys::Address(*wallet)).to_bytes(),
    }
}

fn unsigned(w: &Wallet, keys: Vec<AuthKey>, ref_hash: &B32) -> Authorization {
    Authorization {
        wallet: w.address(),
        principal: [0; 32],
        auth_version: 1,
        ref_block_number: 24_000_000,
        ref_block_hash: *ref_hash,
        machine_group: [0; 32],
        keys,
        limited_key: None,
        wallet_signature: [0; 65],
    }
}

fn signed(nid: &B32, w: &Wallet, mut a: Authorization) -> Authorization {
    a.wallet_signature = w.sign(&a.digest(nid, &rd()));
    a
}

/// An address account's authorization (8.1) by `w`, naming test keys
/// `(i, share)` with their possession proofs, signed by the wallet.
fn auth(nid: &B32, w: &Wallet, named: &[(u32, u16)], ref_hash: &B32) -> Authorization {
    let keys = named.iter().map(|&(i, share)| key(nid, i, share, &w.address())).collect();
    signed(nid, w, unsigned(w, keys, ref_hash))
}

/// A wallet that is a cluster of its own, with `tdh`.
fn alone(wallet: [u8; 20], tdh: u64) -> TdhLeaf {
    TdhLeaf { wallet, cid: keccak256(&wallet), identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 }
}

fn list(day: u32, mut leaves: Vec<TdhLeaf>) -> WalletList {
    leaves.sort_by_key(|l| l.wallet);
    WalletList { day, leaves }
}

fn n(v: &Json) -> u64 {
    v.as_u64().expect("an integer")
}

/// The genesis accounts of a vector: each wallet's label, its test keys and
/// its TDH on the day before genesis, the file's weight.
type Accounts<'a> = &'a [(&'a str, &'a [(u32, u16)], u64)];

/// The roster of `accounts`, each wallet a cluster of its own on N0 - 1,
/// signed for `nid` at rule version 1's entry 0 on day `n0`.
fn build(nid: &B32, n0: u32, seed: &str, ref_hash: &B32, accounts: Accounts<'_>) -> (Vec<u8>, Roster) {
    let wallet = |label: &str| Wallet::from_seed(format!("{seed}{label}").as_bytes());
    let auths: Vec<Authorization> = accounts.iter().map(|(l, k, _)| auth(nid, &wallet(l), k, ref_hash)).collect();
    let leaves = accounts.iter().map(|(l, _, w)| alone(wallet(l).address(), *w)).collect();
    let schedule = entry0(&Rules::v1(*nid), u64::from(n0) * DAY_MS).unwrap();
    let r = roster(nid, &rd(), &schedule, &auths, &list(n0 - 1, leaves), &KeysBls).unwrap();
    (schedule, r)
}

#[test]
fn the_genesis_roster_file_is_section_8s() {
    // 8.9's `genesis`, the same as at the crates' pin:
    // seven address accounts and 12 keys, each wallet's TDH on N0 - 1 its
    // weight. Built from the authorizations and the day's list, the file is
    // the vector's byte for byte.
    let v = vectors();
    let g = &v["8"]["genesis"];
    let nid = network_id(&v);
    let n0 = n(&g["roster"]["day"]) as u32;
    let accounts: Accounts<'_> = &[
        ("g1", &[(0, 1), (1, 1), (2, 2)], 1_000),
        ("g2", &[(3, 1), (4, 1)], 200),
        ("g3", &[(5, 1), (6, 3)], 150),
        ("g4", &[(7, 1)], 150),
        ("g5", &[(8, 1), (9, 1)], 100),
        ("g6", &[(10, 1)], 100),
        ("g7", &[(11, 1)], 100),
    ];
    let ref_hash = keccak256(b"P61 consensus ref block");
    let (_, r) = build(&nid, n0, "P61 consensus wallet ", &ref_hash, accounts);
    assert_eq!(r.bytes, bytes(&g["rosterFile"]), "the roster file");
    assert_eq!(keccak256(&r.bytes), b32(&g["rosterFileHash"]));
    assert_eq!(r.file.tdh_day, n0 - 1);
    assert!(r.left_out.is_empty());
    assert_eq!(r.genesis_day, n0, "the file's tdhDay is the day before genesis");
    for a in g["accounts"].as_array().unwrap() {
        let w: [u8; 20] = bytes(&a["wallet"]).try_into().unwrap();
        let got = r.file.accounts.iter().find(|x| x.auth.wallet == w).map(|x| x.weight);
        assert_eq!(got, Some(n(&a["weight"])), "{}", a["wallet"]);
    }
}

#[test]
fn the_v1_log_anchor_from_its_inputs() {
    // 5.9's `v1Log` anchor, at the crates' pin: rule version 1's entry 0 at
    // T0 and four address accounts. The two files, genesisFilesRoot, the
    // anchor block's root and chainActivationId are the log's. At
    // the reference entry 0 has two more keys, 0x090A and 0x090B, so its
    // schedule file and everything after it differ there; this test reads
    // chain-tx's copy, as `Rules::v1` follows chain-tx's pin, and moves
    // with it.
    let v = vectors();
    let a = &v["5"]["v1Log"]["anchor"];
    let nid = b32(&a["stateCommitmentFields"]["networkId"]);
    let t0 = n(&a["stateCommitmentFields"]["nativeTime"]);
    let accounts: Accounts<'_> =
        &[("g1", &[(0, 1), (1, 1)], 400), ("g2", &[(2, 1)], 300), ("g3", &[(3, 1)], 200), ("g4", &[(4, 1)], 100)];
    let ref_hash = keccak256(b"P61 v1 ref block");
    let (schedule, r) = build(&nid, (t0 / DAY_MS) as u32, "P61 v1 wallet ", &ref_hash, accounts);
    assert_eq!(schedule, bytes(&a["genesisFiles"]["schedule"]), "the schedule file");
    assert_eq!(r.bytes, bytes(&a["genesisFiles"]["roster"]), "the roster file");
    assert_eq!(r.genesis_files_root, b32(&a["genesisFilesRoot"]));
    assert_eq!((r.anchor_root, r.chain_activation_id), (b32(&a["blockRoot"]), b32(&a["chainActivationId"])));
}

#[test]
fn the_schedule_file_is_section_3s_entry_0() {
    // 3.7's `entry0` at the crates' pin: rule version 1's params at T0 give
    // its paramsHash and leaf, and the file holds that entry alone: its
    // ScheduleEntry is the params' CE less RuleParams' 4-byte header, slot
    // 0, T0 and a zero programIdsRoot (3.3).
    let v = vectors();
    let e = &v["3"]["entry0"];
    let nid = network_id(&v);
    let t0 = n(&e["entry"]["activationTimeMs"]);
    let file = entry0(&Rules::v1(nid), t0).unwrap();
    let entries = chain_tx::schedule::decode_schedule_file(&file).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].params_hash, b32(&e["entry"]["paramsHash"]));
    assert_eq!(entries[0].leaf(), b32(&e["leaf"]));
    let ce = bytes(&e["paramsCe"]);
    let want = [
        &[0x41, 0x11, 0, 1, 0, 0, 0, 1][..],
        &1u32.to_be_bytes(),
        &ce[4..],
        &0u64.to_be_bytes(),
        &t0.to_be_bytes(),
        &[0; 32],
    ]
    .concat();
    assert_eq!(file, want);
}

#[test]
fn each_weight_is_section_8s_identity_rule() {
    // 8.9's `v1Weight` at the release (identity weight in rule version 1
    // since the reference, rc.16's pin): its day list, each case's
    // wallet, by its name, authorizing with a key of its own. Each weight
    // is the case's: a cluster's wallets each their identity's TDH, a leaf
    // of a cluster above 16 wallets its own walletTDH, and a wallet with no
    // leaf, or an identity with none, nothing, so the file leaves it out.
    // The vector's `mutation` gives the old per-wallet weights, and no seat
    // weighs that where the two differ.
    let v = vectors();
    let w8 = &v["8"]["v1Weight"];
    let nid = network_id(&v);
    let leaves: Vec<TdhLeaf> = w8["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| TdhLeaf {
            wallet: bytes(&l["wallet"]).try_into().unwrap(),
            cid: b32(&l["cid"]),
            identity_tdh: n(&l["identityTDH"]),
            wallet_tdh: n(&l["walletTDH"]),
            wallet_count: n(&l["walletCount"]) as u8,
        })
        .collect();
    let cases = w8["cases"].as_array().unwrap();
    let name = |c: &Json| c["name"].as_str().unwrap().to_string();
    let wallets: Vec<Wallet> =
        cases.iter().map(|c| Wallet::from_seed(format!("P61 v1 wallet weight {}", name(c)).as_bytes())).collect();
    let ref_hash = keccak256(b"genesis weights");
    let auths: Vec<Authorization> = wallets.iter().zip(0..).map(|(w, i)| auth(&nid, w, &[(i, 1)], &ref_hash)).collect();
    let n0 = 20_769;
    let schedule = entry0(&Rules::v1(nid), u64::from(n0) * DAY_MS).unwrap();
    let day = WalletList { day: n0 - 1, leaves };
    let r = roster(&nid, &rd(), &schedule, &auths, &day, &KeysBls).unwrap();
    let weight_of = |w: &Wallet| r.file.accounts.iter().find(|a| a.auth.wallet == w.address()).map(|a| a.weight);
    let mut left = vec![];
    for (c, w) in cases.iter().zip(&wallets) {
        assert_eq!(bytes(&c["wallet"]), w.address(), "the vector's wallet {}", name(c));
        match n(&c["weight"]) {
            0 => {
                assert_eq!(weight_of(w), None, "{}: weight 0 is left out", name(c));
                left.push(LeftOut {
                    wallet: w.address(),
                    why: if c["leaf"].is_null() { Weightless::NoLeaf } else { Weightless::NoTdh },
                });
            }
            x => assert_eq!(weight_of(w), Some(x), "{}", name(c)),
        }
    }
    left.sort_by_key(|l| l.wallet);
    assert_eq!(r.left_out, left);
    let old = w8["mutation"]["weights"].as_object().unwrap();
    for (c, w) in cases.iter().zip(&wallets) {
        if let Some(per_wallet) = old.get(&name(c)) {
            if n(per_wallet) != n(&c["weight"]) {
                assert_ne!(weight_of(w).unwrap_or(0), n(per_wallet), "{}: not the per-wallet weight", name(c));
            }
        }
    }
    assert_eq!(r.wallet_root, chain_exec::tdh::wallet_root(&day.leaves));
}

/// A world of two address accounts with weight and their schedule.
struct World {
    nid: B32,
    schedule: Vec<u8>,
    a: Wallet,
    b: Wallet,
    ref_hash: B32,
}

impl World {
    fn new() -> World {
        let nid = network_id(&vectors());
        let schedule = entry0(&Rules::v1(nid), 20_769 * DAY_MS).unwrap();
        World {
            nid,
            schedule,
            a: Wallet::from_seed(b"genesis refusal a"),
            b: Wallet::from_seed(b"genesis refusal b"),
            ref_hash: keccak256(b"genesis refusals"),
        }
    }

    fn day(&self) -> WalletList {
        list(20_768, vec![alone(self.a.address(), 100), alone(self.b.address(), 50)])
    }

    fn auth(&self, w: &Wallet, named: &[(u32, u16)]) -> Authorization {
        auth(&self.nid, w, named, &self.ref_hash)
    }

    fn roster(&self, auths: &[Authorization]) -> Result<Roster, Refusal> {
        roster(&self.nid, &rd(), &self.schedule, auths, &self.day(), &KeysBls)
    }

    /// `b`'s authorization changed by `f` and signed again, beside `a`'s
    /// good one: the refusal it gets.
    fn refused_b(&self, f: impl FnOnce(&mut Authorization)) -> Refusal {
        let mut x = self.auth(&self.b, &[(2, 1)]);
        f(&mut x);
        let x = signed(&self.nid, &self.b, x);
        self.roster(&[self.auth(&self.a, &[(0, 1), (1, 1)]), x]).unwrap_err()
    }
}

/// The P61 code and 8.1 check of a refusal of wallet `w`'s authorization.
fn code_of(r: &Refusal, w: &[u8; 20]) -> (u16, Option<u8>) {
    match why_of(r, w) {
        Why::Check(reject) => (reject.code, check_of(&reject)),
        other => panic!("not a check's refusal of {}: {other:?}", hex(w)),
    }
}

/// Why wallet `w`'s authorization is refused, the refusal listing it
/// alone.
fn why_of(r: &Refusal, w: &[u8; 20]) -> Why {
    match r {
        Refusal::Authorizations(faults) if faults.len() == 1 && faults[0].wallet == *w => faults[0].why,
        other => panic!("not a refusal of {} alone: {other:?}", hex(w)),
    }
}

#[test]
fn a_good_world_builds() {
    let w = World::new();
    let r = w.roster(&[w.auth(&w.b, &[(2, 1)]), w.auth(&w.a, &[(0, 1), (1, 1)])]).unwrap();
    let mut want = [w.a.address(), w.b.address()];
    want.sort();
    assert_eq!(
        r.file.accounts.iter().map(|a| a.auth.wallet).collect::<Vec<_>>(),
        want,
        "ascending, whatever the input order"
    );
    // What `roster` returns is what the anchor builds from.
    let files = GenesisFiles { reservations: None, roster: &r.bytes, schedule: &w.schedule };
    let a = anchor::build(&w.nid, &chain_tx::consensus::registry_domain(), &files, &KeysBls).unwrap();
    assert_eq!(
        (a.root, a.chain_activation_id, a.genesis_files_root),
        (r.anchor_root, r.chain_activation_id, r.genesis_files_root)
    );
}

#[test]
fn each_checks_refusal_names_its_wallet_and_rule() {
    use chain_tx::codes::*;
    let w = World::new();
    let b = w.b.address();
    // Check 1: a machine group.
    let r = w.refused_b(|x| x.machine_group = [1; 32]);
    assert_eq!(code_of(&r, &b), (FIELD_RULE, Some(1)));
    assert!(r.to_string().contains("8.1 check 1: 0x010D"), "{r}");
    // Check 2: a share of 0, one of 10,001, a key twice, a key that is no
    // BLS public key, and 17 keys, one past maxValidatorKeysPerAccount.
    for share in [0, 10_001] {
        assert_eq!(code_of(&w.refused_b(|x| x.keys[0].share = share), &b), (AUTH_KEYS, Some(2)), "share {share}");
    }
    let twice = key(&w.nid, 2, 1, &b);
    assert_eq!(code_of(&w.refused_b(|x| x.keys.push(twice)), &b), (AUTH_KEYS, Some(2)));
    assert_eq!(code_of(&w.refused_b(|x| x.keys[0].pubkey = [0x11; 48]), &b), (AUTH_KEYS, Some(2)));
    let seventeen: Vec<AuthKey> = (2..19).map(|i| key(&w.nid, i, 1, &b)).collect();
    assert_eq!(code_of(&w.refused_b(|x| x.keys = seventeen), &b), (AUTH_KEYS, Some(2)));
    // Check 4: another wallet's signature.
    let mut x = w.auth(&w.b, &[(2, 1)]);
    x.wallet_signature = w.a.sign(&x.digest(&w.nid, &rd()));
    let r = w.roster(&[w.auth(&w.a, &[(0, 1)]), x]).unwrap_err();
    assert_eq!(code_of(&r, &b).1, Some(4), "{r}");
    // Check 5: a proof made for another wallet.
    let other = key(&w.nid, 2, 1, &w.a.address());
    let r = w.refused_b(|x| x.keys[0] = other);
    assert_eq!(code_of(&r, &b), (AUTH_POP, Some(5)));
    assert!(r.to_string().contains("8.1 check 5: 0x2C12 AUTH_POP"), "{r}");
    // Check 7: authVersion 0, from an account with no ValidatorAuth.
    assert_eq!(code_of(&w.refused_b(|x| x.auth_version = 0), &b), (AUTH_VERSION, Some(7)));
    // Check 10: a key another genesis account names. The anchor applies the
    // accounts ascending, so the higher wallet's is refused.
    let (lo, hi) = if w.a.address() < b { (&w.a, &w.b) } else { (&w.b, &w.a) };
    let r = w.roster(&[w.auth(lo, &[(5, 1)]), w.auth(hi, &[(5, 1)])]).unwrap_err();
    assert_eq!(code_of(&r, &hi.address()), (KEY_NAMED, Some(10)));
    // The AUTH item's bound: 65 keys, past its list's 64, which no single
    // check gives.
    let many: Vec<AuthKey> = (0..65).map(|_| key(&w.nid, 2, 1, &b)).collect();
    let r = w.roster(&[w.auth(&w.a, &[(0, 1)]), unsigned(&w.b, many, &w.ref_hash)]).unwrap_err();
    assert_eq!(code_of(&r, &b).1, None, "{r}");
    assert!(r.to_string().contains("the AUTH item"), "{r}");
}

#[test]
fn the_first_rosters_own_rules_refuse() {
    let w = World::new();
    let a = w.auth(&w.a, &[(0, 1)]);
    let b = w.b.address();
    let not = |r: Refusal| match why_of(&r, &b) {
        Why::NotGenesis(why) => why,
        other => panic!("{other:?}"),
    };
    let mut x = w.auth(&w.b, &[(2, 1)]);
    x.principal = [7; 32];
    assert_eq!(not(w.roster(&[a.clone(), x]).unwrap_err()), NotGenesis::Principal);
    let x = w.auth(&w.b, &[]);
    assert_eq!(not(w.roster(&[a.clone(), x]).unwrap_err()), NotGenesis::NoKey);
    let grant = CapabilityGrant {
        grantee_kind: 1,
        grantee: [1; 32],
        grantee_key_type: 1,
        grantee_public_key: vec![2; 33],
        ops: vec![0x0901],
        flags: 0,
        scopes: vec![],
        budgets: vec![],
        not_before: 0,
        expires_at: 1,
        accept_mode: 0,
    };
    let x = Authorization { limited_key: Some(grant), ..w.auth(&w.b, &[(2, 1)]) };
    let r = w.roster(&[a.clone(), x]).unwrap_err();
    assert!(r.to_string().contains("no limited key"), "{r}");
    assert_eq!(not(r), NotGenesis::LimitedKey);
    // One authorization a wallet: two of `a` are refused, whatever their
    // versions.
    let later = Authorization { auth_version: 2, ..a.clone() };
    let two = w.roster(&[a.clone(), later]).unwrap_err();
    assert_eq!(why_of(&two, &w.a.address()), Why::TwoForOneWallet);
    // No account with weight, and none at all.
    let stranger = Wallet::from_seed(b"genesis refusal stranger");
    assert_eq!(w.roster(&[w.auth(&stranger, &[(3, 1)])]), Err(Refusal::NoAccount));
    assert_eq!(w.roster(&[]), Err(Refusal::NoAccount));
}

/// `n` unsigned authorizations, each of its own wallet with weight, all
/// naming test key 0.
fn unsigned_many(w: &World, n: u32) -> (Vec<Authorization>, WalletList) {
    let template = w.auth(&w.a, &[(0, 1)]);
    let (mut auths, mut leaves) = (Vec::new(), Vec::new());
    for i in 0..n {
        let mut wallet = [0u8; 20];
        wallet[16..].copy_from_slice(&(i + 1).to_be_bytes());
        auths.push(Authorization { wallet, wallet_signature: [0; 65], ..template.clone() });
        leaves.push(alone(wallet, 1));
    }
    (auths, WalletList { day: 20_768, leaves })
}

#[test]
fn more_accounts_than_the_file_holds_are_refused() {
    // 13,797 accounts with weight, one past RosterFile v1's list: refused
    // by count before any signature is checked.
    let w = World::new();
    let (auths, day) = unsigned_many(&w, MAX_GENESIS_ACCOUNTS + 1);
    let r = roster(&w.nid, &rd(), &w.schedule, &auths, &day, &KeysBls);
    assert_eq!(r, Err(Refusal::TooManyAccounts { accounts: MAX_GENESIS_ACCOUNTS as usize + 1 }));
}

#[test]
fn the_file_holds_13796_accounts() {
    // At the bound the count passes, and each authorization is checked:
    // unsigned, every one fails check 4, the first account's first.
    let w = World::new();
    let (auths, day) = unsigned_many(&w, MAX_GENESIS_ACCOUNTS);
    let Err(Refusal::Authorizations(faults)) = roster(&w.nid, &rd(), &w.schedule, &auths, &day, &KeysBls) else {
        panic!("not refused by its authorizations");
    };
    assert_eq!(faults.len(), MAX_GENESIS_ACCOUNTS as usize);
    assert_eq!(faults[0].wallet, auths[0].wallet);
    assert!(faults.iter().all(|f| matches!(f.why, Why::Check(r) if check_of(&r) == Some(4))));
}

#[test]
fn one_run_lists_every_refusal() {
    // A proof for another wallet, a principal, two of one wallet and a key
    // another account names, beside a good authorization: one run lists
    // all four, ascending by wallet, and writes no file.
    let w = World::new();
    let ws: Vec<Wallet> = (0..5).map(|i| Wallet::from_seed(format!("genesis refusal many {i}").as_bytes())).collect();
    let mut auths = vec![w.auth(&ws[0], &[(0, 1)])];
    let other = key(&w.nid, 1, 1, &ws[0].address());
    auths.push(signed(&w.nid, &ws[1], unsigned(&ws[1], vec![other], &w.ref_hash)));
    let mut p = w.auth(&ws[2], &[(2, 1)]);
    p.principal = [7; 32];
    auths.push(p);
    auths.push(w.auth(&ws[3], &[(3, 1)]));
    auths.push(Authorization { auth_version: 2, ..w.auth(&ws[3], &[(3, 1)]) });
    auths.push(w.auth(&ws[4], &[(0, 1)]));
    let day = list(20_768, ws.iter().map(|x| alone(x.address(), 10)).collect());
    let Err(Refusal::Authorizations(faults)) = roster(&w.nid, &rd(), &w.schedule, &auths, &day, &KeysBls) else {
        panic!("not refused by its authorizations");
    };
    let mut want: Vec<([u8; 20], &str)> = vec![
        (ws[1].address(), "check 5"),
        (ws[2].address(), "principal"),
        (ws[3].address(), "two"),
        // Keys 0 of ws[0] and ws[4]: the higher wallet's is refused by
        // the whole anchor.
        (ws[0].address().max(ws[4].address()), "check 10"),
    ];
    want.sort();
    let got: Vec<([u8; 20], &str)> = faults
        .iter()
        .map(|f| {
            let what = match f.why {
                Why::Check(r) if check_of(&r) == Some(5) => "check 5",
                Why::Check(r) if check_of(&r) == Some(10) => "check 10",
                Why::NotGenesis(NotGenesis::Principal) => "principal",
                Why::TwoForOneWallet => "two",
                other => panic!("{other:?}"),
            };
            (f.wallet, what)
        })
        .collect();
    assert_eq!(got, want);
}

#[test]
fn bad_schedules_and_wallet_lists_are_refused() {
    let w = World::new();
    let auths = [w.auth(&w.a, &[(0, 1)])];
    // A schedule file that does not decode, and one of two entries.
    let r = roster(&w.nid, &rd(), b"no schedule", &auths, &w.day(), &KeysBls);
    assert!(matches!(r, Err(Refusal::Schedule(_))), "{r:?}");
    let mut entries = chain_tx::schedule::decode_schedule_file(&w.schedule).unwrap();
    entries.push(Entry::new(1, vec![], 2_880, 20_770 * DAY_MS));
    let two = encode_schedule_file(&entries).unwrap();
    let r = roster(&w.nid, &rd(), &two, &auths, &w.day(), &KeysBls);
    assert!(matches!(&r, Err(Refusal::Schedule(why)) if why.contains("entry 0 alone")), "{r:?}");
    // A wallet list out of order, and a cluster whose leaves are fewer
    // than its walletCount.
    let mut day = w.day();
    day.leaves.reverse();
    let r = roster(&w.nid, &rd(), &w.schedule, &auths, &day, &KeysBls);
    assert!(matches!(r, Err(Refusal::Wallets(_))), "{r:?}");
    // A cluster whose leaves are fewer than its walletCount: the roster
    // builds, through the anchor every node builds, with the leaf's
    // identity's TDH, since 8.1's weight reads the leaf alone, so every
    // node weighs it the same. chain_exec::tdh::cluster_of would refuse
    // the cluster (5.5's cap, IDENTITY_CREATE); genesis-release counts such
    // clusters for the cut (clustersShort).
    let mut day = w.day();
    let i = day.leaves.iter().position(|l| l.wallet == w.a.address()).unwrap();
    day.leaves[i].wallet_count = 3;
    let r = roster(&w.nid, &rd(), &w.schedule, &auths, &day, &KeysBls).expect("a list every node accepts");
    let a = r.file.accounts.iter().find(|x| x.auth.wallet == w.a.address()).map(|x| x.weight);
    assert_eq!(a, Some(day.leaves[i].identity_tdh));
}

#[test]
fn entry_0s_own_rules() {
    let nid = network_id(&vectors());
    let t0 = 20_769 * DAY_MS;
    assert!(matches!(entry0(&Rules::v1(nid), t0 + 1), Err(Refusal::BadT0 { t0_ms, .. }) if t0_ms == t0 + 1));
    // The mid-day rule: whole epochs into the day, before the day's roster
    // fix less one epoch. At launch's 30 s slots and 8-slot epochs an epoch
    // is 240 s; the fix is at rosterFixMs.
    let r = Rules::v1(nid);
    let epoch = u64::from(r.slot_ms) * u64::from(r.slots_per_epoch);
    let fix = u64::from(r.roster_fix_ms);
    assert_eq!(t0_fault(&r, t0), None, "a day start");
    assert_eq!(t0_fault(&r, t0 + 13 * 3_600_000), None, "13:00, a whole number of epochs");
    assert!(t0_fault(&r, t0 + epoch / 2).unwrap().contains("whole number"));
    // Strictly before the fix less one epoch: the last epoch start below it
    // passes, the next is refused, and so is the fix less one epoch itself
    // when that is an epoch start.
    let last = (fix - epoch - 1) / epoch * epoch;
    assert_eq!(t0_fault(&r, t0 + last), None, "the last epoch start before the fix less an epoch");
    assert!(t0_fault(&r, t0 + last + epoch).unwrap().contains("roster fix"), "one epoch later");
    let mut later = Rules::v1(nid);
    later.version = 2;
    assert_eq!(entry0(&later, t0), Err(Refusal::RuleVersion(2)));
    // A devnet's 2 s slots: with launch's systemChunkItems a block's system
    // commit is past 2% of the shorter vote deadline, and chain-tx's own
    // fault says so; at chain-tx's bound for that deadline they pass 3.2's
    // rules, and an anchor builds on them.
    let mut fast = Rules::v1(nid);
    (fast.slot_ms, fast.block_send_ms, fast.vote_deadline_ms) = (2_000, 100, 1_200);
    let r = entry0(&fast, t0);
    assert!(matches!(&r, Err(Refusal::Schedule(why)) if why.contains("2% of the vote deadline")), "{r:?}");
    fast.system_chunk_items = fast.most_system_chunk_items();
    let schedule = entry0(&fast, t0).unwrap();
    let a = Wallet::from_seed(b"genesis devnet a");
    let auths = [auth(&nid, &a, &[(0, 1)], &keccak256(b"devnet"))];
    let r = roster(&nid, &rd(), &schedule, &auths, &list(20_768, vec![alone(a.address(), 10)]), &KeysBls).unwrap();
    assert_eq!(r.file.accounts.len(), 1);
    // A half-second slot doesn't: the refusal is chain-tx's own fault.
    let mut half = Rules::v1(nid);
    (half.slot_ms, half.block_send_ms, half.vote_deadline_ms) = (500, 100, 300);
    let r = entry0(&half, t0);
    assert!(matches!(&r, Err(Refusal::Schedule(why)) if why.contains("slotMs is a whole number of seconds")), "{r:?}");
}

// ------------------------------------------------- the grant form (v2)

/// A grant-form account of `w` naming test keys `(i, share)`. The pure
/// builder checks no signature or proof (the grant side's, under the daily
/// domains), so these are any bytes.
fn grant(w: &Wallet, named: &[(u32, u16)]) -> Authorization {
    let keys = named
        .iter()
        .map(|&(i, share)| AuthKey { pubkey: bls_key(i).public_key().to_bytes(), share, pop: [7; 96] })
        .collect();
    Authorization { wallet_signature: [9; 65], ..unsigned(w, keys, &keccak256(b"grant form")) }
}

#[test]
fn the_grant_form_roster_is_v1s_body_as_version_2() {
    let w = World::new();
    let c = Wallet::from_seed(b"genesis grants c");
    let accounts = [grant(&w.a, &[(0, 1), (1, 3)]), grant(&w.b, &[(2, 10_000)]), grant(&c, &[(3, 1)])];
    // `c` has no leaf: left out, unchecked.
    let r = roster_from_grants(&w.nid, &w.schedule, &accounts, &w.day(), &KeysBls).unwrap();
    assert_eq!(r.left_out, vec![LeftOut { wallet: c.address(), why: Weightless::NoLeaf }]);
    assert_eq!(r.file.accounts.len(), 2);
    assert_eq!((r.genesis_day, r.file.tdh_day), (20_769, 20_768));
    // The bytes: 0x4116, version 2, then v1's body byte for byte.
    assert_eq!(&r.bytes[..4], &[0x41, 0x16, 0x00, 0x02]);
    assert_eq!(&r.bytes[4..], &r.file.encode().unwrap()[4..]);
    assert_eq!(decode_v2(&r.bytes), Ok(r.file.clone()));
    // The core reads both versions; decode_v2 reads v2
    // alone.
    assert_eq!(RosterFile::decode(&r.bytes), Ok(r.file.clone()));
    let v1 = RosterFile { version: chain_tx::consensus::ROSTER_AUTHORIZATIONS, ..r.file.clone() };
    assert_eq!(decode_v2(&v1.encode().unwrap()), Err(Reject::new(chain_tx::codes::UNKNOWN_SCHEMA)));
    // Each wallet here is alone, so its identity's TDH is its own.
    let weight = |x: &Wallet| r.file.accounts.iter().find(|a| a.auth.wallet == x.address()).map(|a| a.weight);
    assert_eq!((weight(&w.a), weight(&w.b)), (Some(100), Some(50)));
}

#[test]
fn every_grant_form_refusal_in_one_run() {
    use chain_tx::codes::*;
    let w = World::new();
    let ws: Vec<Wallet> = (0..11).map(|i| Wallet::from_seed(format!("genesis grants {i}").as_bytes())).collect();
    let mut accounts = vec![];
    let mut p = grant(&ws[0], &[(0, 1)]);
    p.principal = [1; 32];
    accounts.push(p);
    accounts.push(grant(&ws[1], &[]));
    let limited = CapabilityGrant {
        grantee_kind: 1,
        grantee: [1; 32],
        grantee_key_type: 1,
        grantee_public_key: vec![2; 33],
        ops: vec![0x0901],
        flags: 0,
        scopes: vec![],
        budgets: vec![],
        not_before: 0,
        expires_at: 1,
        accept_mode: 0,
    };
    accounts.push(Authorization { limited_key: Some(limited), ..grant(&ws[2], &[(2, 1)]) });
    accounts.push(Authorization { machine_group: [1; 32], ..grant(&ws[3], &[(3, 1)]) });
    accounts.push(grant(&ws[4], &(4..21).map(|i| (i, 1)).collect::<Vec<_>>()));
    accounts.push(grant(&ws[5], &[(21, 0)]));
    accounts.push(grant(&ws[6], &[(22, 10_001)]));
    accounts.push(grant(&ws[7], &[(23, 1), (23, 1)]));
    let mut bad = grant(&ws[8], &[(24, 1)]);
    bad.keys[0].pubkey = [0x11; 48];
    accounts.push(bad);
    // Key 30 in two accounts: the higher wallet's is refused.
    accounts.push(grant(&ws[9], &[(30, 1)]));
    accounts.push(grant(&ws[10], &[(30, 1)]));
    // Two of one wallet.
    accounts.push(grant(&w.a, &[(40, 1)]));
    accounts.push(Authorization { auth_version: 2, ..grant(&w.a, &[(41, 1)]) });
    let mut leaves: Vec<TdhLeaf> = ws.iter().map(|x| alone(x.address(), 10)).collect();
    leaves.push(alone(w.a.address(), 10));
    let day = list(20_768, leaves);
    let Err(Refusal::Authorizations(faults)) = roster_from_grants(&w.nid, &w.schedule, &accounts, &day, &KeysBls)
    else {
        panic!("not refused by its accounts");
    };
    let why = |x: &[u8; 20]| faults.iter().find(|f| f.wallet == *x).map(|f| f.why);
    let code = |x: &Wallet| match why(&x.address()) {
        Some(Why::Check(r)) => Some(r.code),
        _ => None,
    };
    assert_eq!(why(&ws[0].address()), Some(Why::NotGenesis(NotGenesis::Principal)));
    assert_eq!(why(&ws[1].address()), Some(Why::NotGenesis(NotGenesis::NoKey)));
    assert_eq!(why(&ws[2].address()), Some(Why::NotGenesis(NotGenesis::LimitedKey)));
    assert_eq!(code(&ws[3]), Some(FIELD_RULE));
    for x in &ws[4..9] {
        assert_eq!(code(x), Some(AUTH_KEYS), "{}", hex(&x.address()));
    }
    let (lo, hi) = if ws[9].address() < ws[10].address() { (&ws[9], &ws[10]) } else { (&ws[10], &ws[9]) };
    assert_eq!((why(&lo.address()), code(hi)), (None, Some(KEY_NAMED)));
    assert_eq!(why(&w.a.address()), Some(Why::TwoForOneWallet));
    assert_eq!(faults.len(), 11, "every refusal, once each");
    assert!(faults.windows(2).all(|p| p[0].wallet < p[1].wallet), "ascending by wallet");
}

#[test]
fn the_first_chains_network_id_is_its_own() {
    // 1.1: "6529-chain-1" under the daily network's
    // genesis commitment, never the daily network's own ID.
    let nid = first_chain_network_id();
    assert_eq!(hex(&nid), "0xf2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf");
    assert_ne!(nid, chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    let daily = chain_tx::ids::network_id(
        chain_tx::ids::CHAIN_ID_VALIDATOR_2,
        &chain_tx::hash::unhex32(DAILY_GENESIS_COMMITMENT).unwrap(),
    );
    assert_eq!(daily, chain_tx::ids::NETWORK_ID_VALIDATOR_2, "the commitment is the daily network's");
}

#[test]
fn the_rosters_day_is_before_the_genesis_day() {
    // A wallet list of the genesis day or later is no finished day before
    // T0: both forms refuse it, before reading an account.
    let w = World::new();
    for day in [20_769, 20_770] {
        let late = WalletList { day, ..w.day() };
        let want = Err(Refusal::WalletDay { day, genesis_day: 20_769 });
        assert_eq!(roster(&w.nid, &rd(), &w.schedule, &[w.auth(&w.a, &[(0, 1)])], &late, &KeysBls), want);
        let r = roster_from_grants(&w.nid, &w.schedule, &[grant(&w.a, &[(0, 1)])], &late, &KeysBls);
        assert!(matches!(r, Err(Refusal::WalletDay { .. })), "{r:?}");
    }
}

#[test]
fn version_zero_grants_are_seated_and_listed() {
    // In v2 check 7 does not apply at the anchor: a grant of authVersion 0
    // is seated as is, and listed for the cut's dry run.
    let w = World::new();
    let accounts = [Authorization { auth_version: 0, ..grant(&w.a, &[(0, 1)]) }, grant(&w.b, &[(1, 1)])];
    let r = roster_from_grants(&w.nid, &w.schedule, &accounts, &w.day(), &KeysBls).unwrap();
    assert_eq!(r.file.accounts.len(), 2);
    assert_eq!(r.version_zero, vec![w.a.address()]);
}

#[test]
fn a_key_shared_with_a_refused_account_shows_in_the_same_run() {
    // The lower wallet is refused for its principal and also names key 9;
    // the higher wallet naming key 9 is refused for the shared key in the
    // same run.
    let w = World::new();
    let (lo, hi) = if w.a.address() < w.b.address() { (&w.a, &w.b) } else { (&w.b, &w.a) };
    let mut first = grant(lo, &[(9, 1)]);
    first.principal = [3; 32];
    let accounts = [first, grant(hi, &[(9, 1)])];
    let Err(Refusal::Authorizations(faults)) = roster_from_grants(&w.nid, &w.schedule, &accounts, &w.day(), &KeysBls)
    else {
        panic!("not refused");
    };
    assert_eq!(faults.len(), 2);
    let hi_why = faults.iter().find(|f| f.wallet == hi.address()).unwrap().why;
    assert!(matches!(hi_why, Why::Check(r) if r.code == chain_tx::codes::KEY_NAMED), "{hi_why:?}");
}

#[test]
fn the_file_bound_binds_before_check_12() {
    // Check 12's maxCandidates at launch is above RosterFile v1's 13,796
    // accounts, so a file the count admits never fills the candidate list;
    // the builder keeps check 12 for rule sets where it would.
    let r = Rules::v1(network_id(&vectors()));
    assert!(r.max_candidates() >= u64::from(MAX_GENESIS_ACCOUNTS), "maxCandidates {}", r.max_candidates());
}

#[test]
fn each_relaunch_is_a_network_of_its_own() {
    // 6529-chain-k for k from 1: k 2 differs from k 1, neither is the
    // daily network's ID, and k 0 is none.
    let (one, two) = (chain_network_id(1).unwrap(), chain_network_id(2).unwrap());
    assert_eq!(one, first_chain_network_id());
    assert_ne!(one, two);
    assert!(one != chain_tx::ids::NETWORK_ID_VALIDATOR_2 && two != chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    assert_eq!(chain_network_id(0), None);
}

/// The first chain's NETWORK_ID as genesis-release writes it is the one
/// the core's specification constant names (1.1).
#[test]
fn chain_1s_network_id_is_the_cores_constant() {
    assert_eq!(chain_network_id(1), Some(chain_tx::ids::NETWORK_ID_CHAIN_1));
    assert_eq!(first_chain_network_id(), chain_tx::ids::NETWORK_ID_CHAIN_1);
}

#[test]
fn the_seat_weight_is_the_chains_one_rule() {
    // The probe G2 of the grants review: an identity's pick is a hot
    // wallet with no TDH of its own, beside a cold wallet holding 500. By
    // 8.1's rule since draft A, the identity's TDH, it is seated with 500;
    // `b`, alone, weighs 50. Each seat weighs what the chain's own rule,
    // `address_weight`, gives the same wallet over the same list, so the
    // first roster weighs a seat as every later fix does.
    let w = World::new();
    let (hot, cold) = (Wallet::from_seed(b"genesis g2 hot"), Wallet::from_seed(b"genesis g2 cold"));
    let cid = keccak256(b"genesis g2 identity");
    let leaf =
        |x: &Wallet, tdh| TdhLeaf { wallet: x.address(), cid, identity_tdh: 500, wallet_tdh: tdh, wallet_count: 2 };
    let day = list(20_768, vec![leaf(&hot, 0), leaf(&cold, 500), alone(w.b.address(), 50)]);
    let accounts = [grant(&hot, &[(0, 1)]), grant(&w.b, &[(1, 1)])];
    let weight = |r: &GrantRoster, x: &[u8; 20]| r.file.accounts.iter().find(|a| a.auth.wallet == *x).map(|a| a.weight);
    let r = roster_from_grants(&w.nid, &w.schedule, &accounts, &day, &KeysBls).unwrap();
    assert!(r.left_out.is_empty());
    assert_eq!((weight(&r, &hot.address()), weight(&r, &w.b.address())), (Some(500), Some(50)));
    let mut held = HeldLists::new();
    let lists = Lists { leaves: day.leaves.clone(), ..Lists::default() };
    let roots = held.insert_lists(day.day, lists).unwrap();
    for x in [hot.address(), w.b.address()] {
        let chain = chain_exec::consensus::weight::address_weight(&held, &roots, &x).unwrap();
        assert_eq!(weight(&r, &x), Some(chain), "the chain's rule");
    }
    // An identity with no TDH at all is still left out.
    let none = |x: &Wallet| TdhLeaf { wallet: x.address(), cid, identity_tdh: 0, wallet_tdh: 0, wallet_count: 2 };
    let empty = list(20_768, vec![none(&hot), none(&cold), alone(w.b.address(), 50)]);
    let r = roster_from_grants(&w.nid, &w.schedule, &accounts, &empty, &KeysBls).unwrap();
    assert_eq!(r.left_out, vec![LeftOut { wallet: hot.address(), why: Weightless::NoTdh }]);
    // A leaf of a cluster above 16 wallets is a cluster of its own (5.2):
    // its wallet weighs its own walletTDH, 7, not the cluster's 1,023.
    let big: Vec<Wallet> = (0..17).map(|i| Wallet::from_seed(format!("genesis g2 big {i}").as_bytes())).collect();
    let big_cid = keccak256(b"genesis g2 big identity");
    let leaves = big
        .iter()
        .enumerate()
        .map(|(i, x)| TdhLeaf {
            wallet: x.address(),
            cid: big_cid,
            identity_tdh: 1_023,
            wallet_tdh: if i == 0 { 7 } else { 63 + (i as u64 % 2) },
            wallet_count: 17,
        })
        .chain([alone(w.b.address(), 50)])
        .collect();
    let r = roster_from_grants(
        &w.nid,
        &w.schedule,
        &[grant(&big[0], &[(2, 1)]), accounts[1].clone()],
        &list(20_768, leaves),
        &KeysBls,
    )
    .unwrap();
    assert_eq!(weight(&r, &big[0].address()), Some(7));
}

/// `vectors/chain/schedule-entry0.hex`: a genesis `schedule` file as the
/// genesis tooling writes it ([`entry0`], rule version 1, T0 at the start
/// of 12 Nov 2026, its issuanceStartDay, which entry 0 must equal), for
/// packaging/scripts/history_checkpoint.py's `genesis_day`, which reads
/// entry 0's activationTimeMs from the file's tail. A field added after
/// programIdsRoot changes these bytes and fails that script's test, not a
/// release. Regenerate with `CHAIN_WRITE_VECTORS=1`.
#[test]
fn entry_zeros_schedule_file_is_the_vector_the_release_scripts_read() {
    let nid = network_id(&vectors());
    let file = entry0(&Rules::v1(nid), 20_769 * DAY_MS).unwrap();
    let text: String = file.iter().map(|b| format!("{b:02x}")).collect::<String>() + "\n";
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/chain/schedule-entry0.hex");
    if std::env::var_os("CHAIN_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
        std::fs::write(path, &text).unwrap();
    }
    let held = std::fs::read_to_string(path).unwrap_or_default().replace("\r\n", "\n");
    assert_eq!(held, text, "vectors/chain/schedule-entry0.hex is not entry0's file: regenerate it");
}
