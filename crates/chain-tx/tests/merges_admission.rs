//! The identity merges at admission (P61, "Identity merges: rule version
//! 10"): IDENTITY_MERGE and IDENTITY_MERGE_STEP under rule version 7's rule
//! set with `merges::open` over its definition and its version raised to 10
//! (`opened`), a test's stand-in for the row that will carry them. Step 1
//! under the rule sets that don't run them; step 5's header rules and the
//! list's form; step 6; step 8's two passes over real signatures; sigWork
//! and step 9's work bound; and the section's vectors (vectors-merges.json,
//! the reference), step 9's side tests among them: a side with no
//! identity policy signs with every wallet, one with a policy by its POLICY
//! rule.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{admit, check_signature_list, verify_signature, SignedTx, JOINER_OPS};
use chain_tx::hash::{hex, unhex, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE, ROLE_SIGNER, ROLE_SPONSOR};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::merges::{self, IdentityMerge, IdentityMergeStep};
use chain_tx::ops::{code, IdentityJoin, Op};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::work::{admission_bound, admission_bound_for, admission_op_work, signatures_work};
use chain_tx::Rules;
use serde_json::Value as J;

mod common;

use common::v1::{k_of, rating, session_header, wallet_header};

fn row7() -> Rules {
    Rules::row7_preview(NETWORK_ID_VALIDATOR_2)
}

/// Rule version 7's rule set with the merges opened over its definition,
/// maxMergedAliases 8, at rule version 10.
fn opened() -> Rules {
    let mut r = row7();
    let mut d = Definition::of(&r);
    merges::open(&mut d);
    r.define(&d);
    r.max_merged_aliases = 8;
    r.version = 10;
    r
}

/// `opened`'s rule set at rule version 7, row 7's registry: the section's
/// prices and the vectors' (P61, "Work and fee"), which hold no P65 row.
/// Whether rule version 10's registry holds the pTDH row's keys depends on
/// where the rows sit (`the_work_bound`).
fn priced() -> Rules {
    Rules { version: 7, ..opened() }
}

/// The merges' row: the table's first rule version that runs
/// IDENTITY_MERGE, once composition or a provisional row puts one there,
/// else `opened`, its stand-in at rule version 10.
fn our_row() -> Rules {
    let row = (1..)
        .map_while(|v| chain_tx::versions::definition(v).map(|d| (v, d)))
        .find(|(_, d)| d.ops.contains(&(code::IDENTITY_MERGE, 1)));
    match row {
        Some((v, d)) => {
            let mut r = row7();
            r.define(d);
            r.max_merged_aliases = 8;
            r.version = v;
            r
        }
        None => opened(),
    }
}

/// The table's pTDH row (`Rules::ptdh_preview`) with the merges opened
/// over its definition, as a pTDH row after the merges' holds them.
fn over_ptdh() -> Rules {
    let mut r = Rules::ptdh_preview(NETWORK_ID_VALIDATOR_2);
    let mut d = Definition::of(&r);
    merges::open(&mut d);
    r.define(&d);
    r.max_merged_aliases = 8;
    r
}

/// Whether rule set `r`'s rule version registers every one of the pTDH
/// row's keys (`params::KEYS_PTDH`).
fn registers_p65(r: &Rules) -> bool {
    chain_tx::params::KEYS_PTDH.iter().all(|k| r.registered().contains(k))
}

fn w(seed: &str) -> Wallet {
    Wallet::from_seed(seed.as_bytes())
}

/// p's entry 0 and its other wallet; q's three, ascending by address.
fn sides() -> (Wallet, Wallet, Vec<Wallet>) {
    let mut q = vec![w("merge q one"), w("merge q two"), w("merge q three")];
    q.sort_by_key(|x| x.address());
    (w("merge p entry 0"), w("merge p two"), q)
}

const Q: B32 = [0xb2; 32];

fn merge_op(max_units: u16) -> Op {
    Op::IdentityMerge(IdentityMerge { from: Q, keep_handle: 0, max_units })
}

fn header(by: &Wallet) -> TxHeader {
    TxHeader { rule_version: 10, key_id: by.key_id(), max_work: 6_000_000, ..wallet_header() }
}

/// The transaction, its list signed by each (role, wallet) in order.
fn tx(h: TxHeader, op: &Op, list: &[(u8, &Wallet)]) -> SignedTx {
    let mut t = SignedTx {
        network_id: NETWORK_ID_VALIDATOR_2,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = t.tx_id().unwrap();
    t.signatures = list.iter().map(|(role, x)| SigEntry { role: *role, ..x.entry(&id) }).collect();
    t
}

fn go(t: &SignedTx, r: &Rules) -> Result<(), Reject> {
    admit(&t.encode().unwrap(), r).map(|_| ())
}

/// Steps 1 to 8: admission, then the signatures.
fn through_8(t: &SignedTx, r: &Rules) -> Result<Vec<[u8; 20]>, Reject> {
    let a = admit(&t.encode().unwrap(), r)?;
    Ok(verify_signature(&a, None, &Native)?.cosigners().to_vec())
}

fn item(i: u32) -> Reject {
    Reject::signatures(codes::SIGNATURE_LIST, i)
}

#[test]
fn only_a_rule_set_that_opened_them_runs_them() {
    let (e0, _, q) = sides();
    let t = tx(header(&e0), &merge_op(0), &[(ROLE_SIGNER, &e0), (ROLE_MERGE_SOURCE, &q[0])]);
    assert_eq!(go(&t, &opened()), Ok(()));
    let mut r7 = row7();
    r7.version = 10;
    assert_eq!(go(&t, &r7), Err(Reject::new(codes::UNKNOWN_VERSION)), "step 1: defined, not run");
    let st = Op::IdentityMergeStep(IdentityMergeStep { into: [0xa1; 32], max_units: 1 });
    let ts = tx(header(&e0), &st, &[(ROLE_SIGNER, &e0)]);
    assert_eq!(go(&ts, &opened()), Ok(()));
    assert_eq!(go(&ts, &r7), Err(Reject::new(codes::UNKNOWN_VERSION)));
}

/// Role 5 sits behind the merges' row. A rule set whose definition lacks
/// `merges::open` runs neither merge operation, so step 1 refuses 0x0113
/// (with its role 5 entry) and 0x0114 before step 5 reads a list; and step
/// 5 takes a MERGE_SOURCE entry on no operation such a rule set runs. Rule
/// set L, every row of the first chain and the switch, each at its own
/// maxCosigners and at 15, each operation it runs, under fee modes 3 and
/// 2: the list step 5 takes (entry 0, IDENTITY_JOIN's joiner after it,
/// fee mode 2's sponsor) passes, and that list with a role 5 entry put in
/// at any place after entry 0, or after a co-signer, fails 0x010F.
#[test]
fn role_5_only_behind_the_merges_row() {
    let (e0, e2, q) = sides();
    let merge = tx(header(&e0), &merge_op(0), &[(ROLE_SIGNER, &e0), (ROLE_MERGE_SOURCE, &q[0])]);
    let st = Op::IdentityMergeStep(IdentityMergeStep { into: [0xa1; 32], max_units: 1 });
    let step = tx(header(&e0), &st, &[(ROLE_SIGNER, &e0)]);
    let id = merge.tx_id().unwrap();
    let as_role = |role: u8, x: &Wallet| SigEntry { role, ..x.entry(&id) };
    let s0 = as_role(ROLE_SIGNER, &e0);
    let s2 = as_role(ROLE_COSIGNER, &e2);
    let s5 = as_role(ROLE_MERGE_SOURCE, &q[0]);
    let joiner = as_role(ROLE_JOINER, &q[1]);
    let sponsor = as_role(ROLE_SPONSOR, &q[2]);
    // Rule set L and rows 1 to 9: row 10, which opens the identity merges,
    // and the switch after it run them.
    let mut sets = vec![("rule set L".to_string(), Definition::later())];
    sets.extend((1..10).map(|v| (format!("rule version {v}"), chain_tx::versions::definition(v).unwrap())));
    assert_eq!(sets.len(), 10, "rule set L and nine rows");
    for v in 10..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = chain_tx::versions::definition(v).unwrap();
        assert!(merges::OPS.iter().all(|c| d.ops.iter().any(|(o, _)| o == c)), "rule version {v} runs the merges");
    }
    let mut refused = 0;
    for (name, d) in &sets {
        for c in merges::OPS {
            assert!(!d.ops.iter().any(|(o, _)| *o == c), "{name} runs 0x{c:04X}");
        }
        let mut r = row7();
        r.define(d);
        r.version = 10;
        assert_eq!(go(&merge, &r), Err(Reject::new(codes::UNKNOWN_VERSION)), "{name}: step 1 refuses 0x0113");
        assert_eq!(go(&step, &r), Err(Reject::new(codes::UNKNOWN_VERSION)), "{name}: step 1 refuses 0x0114");
        for most in [d.max_cosigners, 15] {
            r.max_cosigners = most;
            for &(op_type, _) in &d.ops {
                let joins = JOINER_OPS.contains(&op_type);
                // No rule set enables fee mode 2 beside IDENTITY_JOIN.
                for fee_mode in [3u8, 2].into_iter().filter(|m| *m == 3 || !joins) {
                    let h = TxHeader { fee_mode, ..header(&e0) };
                    let on = |list: Vec<SigEntry>| SignedTx {
                        header: h.clone(),
                        op_type,
                        signatures: list,
                        ..merge.clone()
                    };
                    let mut taken = vec![s0.clone()];
                    if fee_mode == 2 {
                        taken.push(sponsor.clone());
                    }
                    if joins {
                        taken.push(joiner.clone());
                    }
                    let what = format!("{name}, maxCosigners {most}, 0x{op_type:04X}, fee mode {fee_mode}");
                    assert_eq!(check_signature_list(&on(taken.clone()), &r), Ok(()), "{what}: the list it takes");
                    let mut lists: Vec<Vec<SigEntry>> = (1..=taken.len())
                        .map(|at| {
                            let mut l = taken.clone();
                            l.insert(at, s5.clone());
                            l
                        })
                        .collect();
                    lists.push(taken.iter().cloned().chain([s2.clone(), s5.clone()]).collect());
                    for l in lists {
                        let roles: Vec<u8> = l.iter().map(|s| s.role).collect();
                        let got = check_signature_list(&on(l), &r);
                        assert!(
                            matches!(got, Err(Reject { code: codes::SIGNATURE_LIST, .. })),
                            "{what}, roles {roles:?}: {got:?}"
                        );
                        refused += 1;
                    }
                }
            }
        }
    }
    assert!(refused > 0);
}

/// Step 5's header rules: both wallet-only (0x020D, header field 3);
/// IDENTITY_MERGE never with principal zero (0x020C), IDENTITY_MERGE_STEP
/// with it or without.
#[test]
fn step_5_wallet_only_and_the_principal() {
    let r = opened();
    let (e0, _, q) = sides();
    let session = TxHeader { rule_version: 10, max_work: 6_000_000, ..session_header() };
    let st = Op::IdentityMergeStep(IdentityMergeStep { into: [0xa1; 32], max_units: 1 });
    for op in [merge_op(0), st.clone()] {
        let mut t = tx(session.clone(), &op, &[]);
        t.signatures = vec![SigEntry { role: 0, key_type: 2, sig: vec![1; 64], proof: vec![] }];
        assert_eq!(go(&t, &r), Err(Reject::header(codes::WALLET_ONLY_OP, 3)), "0x{:04X}", op.code());
    }
    let zero = TxHeader { principal: ZERO32, ..header(&e0) };
    let t = tx(zero.clone(), &merge_op(0), &[(ROLE_SIGNER, &e0), (ROLE_MERGE_SOURCE, &q[0])]);
    assert_eq!(go(&t, &r), Err(Reject::header(codes::PRE_IDENTITY_OP, 2)));
    assert_eq!(go(&tx(zero, &st, &[(ROLE_SIGNER, &e0)]), &r), Ok(()));
    // A second entry on IDENTITY_MERGE_STEP: 1.14's item 2.
    let two = tx(header(&e0), &st, &[(ROLE_SIGNER, &e0), (ROLE_COSIGNER, &q[0])]);
    assert_eq!(go(&two, &r), Err(item(2)));
}

/// Step 5's list: role 2 entries before role 5 ones, at least one role 5,
/// each keyType 1 with a 65-byte sig and no proof; and a role-5 entry on
/// another operation fails by that operation's rule.
#[test]
fn step_5_the_lists_form() {
    let r = opened();
    let (e0, b, q) = sides();
    let h = header(&e0);
    let op = merge_op(0);
    assert_eq!(go(&tx(h.clone(), &op, &[(0, &e0)]), &r), Err(item(0)), "entry 0 alone");
    assert_eq!(go(&tx(h.clone(), &op, &[(0, &e0), (2, &b)]), &r), Err(item(2)), "no role 5");
    assert_eq!(go(&tx(h.clone(), &op, &[(0, &e0), (5, &q[0]), (2, &b)]), &r), Err(item(3)), "2 after 5");
    assert_eq!(go(&tx(h.clone(), &op, &[(0, &e0), (3, &b), (5, &q[0])]), &r), Err(item(2)), "role 3");
    assert_eq!(go(&tx(h.clone(), &op, &[(0, &e0), (4, &b), (5, &q[0])]), &r), Err(item(2)), "role 4");
    let mut t = tx(h.clone(), &op, &[(0, &e0), (2, &b), (5, &q[0])]);
    t.signatures[2].sig.truncate(64);
    assert_eq!(go(&t, &r), Err(item(3)), "a 64-byte sig");
    let mut t = tx(h.clone(), &op, &[(0, &e0), (2, &b), (5, &q[0])]);
    t.signatures[1].key_type = 3;
    assert_eq!(go(&t, &r), Err(item(2)), "keyType 3 after entry 0");
    let mut t = tx(h.clone(), &op, &[(0, &e0), (2, &b), (5, &q[0])]);
    t.signatures[2].proof = vec![1];
    assert_eq!(go(&t, &r), Err(item(3)), "a proof");
    assert_eq!(go(&tx(h.clone(), &op, &[(0, &e0), (2, &b), (5, &q[0]), (5, &q[1])]), &r), Ok(()));
    // On IDENTITY_JOIN: a wrong second entry, item 2.
    let join = Op::IdentityJoin(IdentityJoin { wallet: q[0].address() });
    assert_eq!(go(&tx(h.clone(), &join, &[(0, &e0), (5, &q[0])]), &r), Err(item(2)));
    assert_eq!(go(&tx(h.clone(), &join, &[(0, &e0), (ROLE_JOINER, &q[0])]), &r), Ok(()));
    // On RATING_SET: no entry after entry 0 since rule version 6 (1.14),
    // item 2.
    let rs = tx(h, &rating(), &[(0, &e0), (2, &b), (5, &q[0])]);
    assert_eq!(go(&rs, &r), Err(item(2)));
}

#[test]
fn step_6_in_field_order() {
    let r = opened();
    let (e0, _, q) = sides();
    let list = [(ROLE_SIGNER, &e0), (ROLE_MERGE_SOURCE, &q[0])];
    let m = |from, keep_handle, max_units| Op::IdentityMerge(IdentityMerge { from, keep_handle, max_units });
    let h = header(&e0);
    assert_eq!(go(&tx(h.clone(), &m(ZERO32, 0, 0), &list), &r), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
    assert_eq!(go(&tx(h.clone(), &m(h.principal, 0, 0), &list), &r), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
    assert_eq!(go(&tx(h.clone(), &m(Q, 2, 0), &list), &r), Err(Reject::field(codes::BAD_ENUM, 2, 0)));
    assert_eq!(go(&tx(h.clone(), &m(Q, 1, 49), &list), &r), Err(Reject::field(codes::FIELD_BOUND, 3, 0)));
    assert_eq!(go(&tx(h.clone(), &m(Q, 1, 48), &list), &r), Ok(()));
    let s = |into, max_units| Op::IdentityMergeStep(IdentityMergeStep { into, max_units });
    let one = [(ROLE_SIGNER, &e0)];
    assert_eq!(go(&tx(h.clone(), &s(ZERO32, 1), &one), &r), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
    assert_eq!(go(&tx(h.clone(), &s(Q, 0), &one), &r), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    assert_eq!(go(&tx(h, &s(Q, 49), &one), &r), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
}

/// Step 8: every signature first, in list order, then the order of the
/// addresses; the recovered addresses go on to step 9, roles 2 and 5 alike.
#[test]
fn step_8_the_signatures_then_the_order() {
    let r = opened();
    let (e0, b, q) = sides();
    let h = header(&e0);
    let op = merge_op(0);
    let all = [(0, &e0), (2, &b), (5, &q[0]), (5, &q[1]), (5, &q[2])];
    let t = tx(h.clone(), &op, &all);
    let want: Vec<[u8; 20]> = [&b, &q[0], &q[1], &q[2]].iter().map(|x| x.address()).collect();
    assert_eq!(through_8(&t, &r), Ok(want));
    // Out of order, twice, entry 0's again, a role-2 entry's again.
    let o = |list: &[(u8, &Wallet)]| through_8(&tx(h.clone(), &op, list), &r).map(|_| ());
    assert_eq!(o(&[(0, &e0), (2, &b), (5, &q[1]), (5, &q[0])]), Err(item(4)));
    assert_eq!(o(&[(0, &e0), (2, &b), (5, &q[0]), (5, &q[0])]), Err(item(4)));
    assert_eq!(o(&[(0, &e0), (2, &b), (5, &e0)]), Err(item(3)));
    assert_eq!(o(&[(0, &e0), (2, &b), (5, &b)]), Err(item(3)));
    assert_eq!(o(&[(0, &e0), (2, &e0), (5, &q[0])]), Err(item(2)));
    // A signature that recovers nothing names its entry, item 3, before the
    // order fault at item 4: every signature first.
    let mut t = tx(h, &op, &[(0, &e0), (2, &b), (5, &q[1]), (5, &q[0])]);
    t.signatures[2].sig[..32].fill(0);
    let got = through_8(&t, &r).unwrap_err();
    assert_eq!(got.detail, item(3).detail, "{got:?}");
    assert!(matches!(got.code, codes::BAD_SIGNATURE | codes::NONCANONICAL_SIGNATURE), "{got:?}");
}

/// sigWork counts every entry, roles 2 and 5 alike; step 9's bound counts
/// each entry after entry 0's reads, and IDENTITY_MERGE_STEP's envelope by
/// its principal. IDENTITY_MERGE's admission opWork is 361,200, plus
/// 131,900 (q's PtdhHolder at check 7, p's at check 8 and each moved
/// wallet's mask reads, 2 x 3,700 + 15 x 8,300) exactly when its rule
/// version registers the pTDH row's keys,
/// wherever the merges' row sits: on that row (`our_row`) and on the pTDH
/// row over it (`over_ptdh`). The rest at the section's prices (`priced`).
#[test]
fn the_work_bound() {
    for (name, r) in [("the merges' row", our_row()), ("the pTDH row over it", over_ptdh())] {
        let p65 = registers_p65(&r);
        assert_eq!(r.ptdh(), p65, "{name}: the pTDH rules follow its keys");
        let want = 361_200 + if p65 { 131_900 } else { 0 };
        assert_eq!(admission_op_work(&merge_op(0), &r), Some(want), "{name} at {}, P65's keys: {p65}", r.version);
    }
    assert!(registers_p65(&over_ptdh()) && !registers_p65(&priced()));
    let r = priced();
    let sig = |role| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let two = [sig(0), sig(5)];
    let sixteen: Vec<SigEntry> =
        std::iter::once(sig(0)).chain((0..8).map(|_| sig(2))).chain((0..7).map(|_| sig(5))).collect();
    assert_eq!(signatures_work(&two), Some(180_000));
    assert_eq!(signatures_work(&sixteen), Some(16 * 90_000));
    assert_eq!(admission_op_work(&merge_op(0), &r), Some(361_200));
    assert_eq!(admission_bound(&merge_op(0), &two, &r, false), Some(559_100));
    assert_eq!(admission_bound(&merge_op(48), &two, &r, false), Some(3_679_100));
    assert_eq!(admission_bound(&merge_op(0), &sixteen, &r, false), Some(1_904_500));
    assert_eq!(admission_bound(&merge_op(48), &sixteen, &r, false), Some(5_024_500));
    let st = |m| Op::IdentityMergeStep(IdentityMergeStep { into: Q, max_units: m });
    let one = [sig(0)];
    let stored = chain_tx::work::Stored::most(&r);
    assert_eq!(admission_bound_for(&st(1), false, &one, &r, false, &stored), Some(217_750));
    assert_eq!(admission_bound_for(&st(48), false, &one, &r, false, &stored), Some(3_272_750));
    assert_eq!(admission_bound_for(&st(4), true, &one, &r, false, &stored), Some(402_950));
    assert_eq!(admission_bound_for(&merge_op(0), true, &two, &r, false, &stored), Some(559_100), "only the step's");
    // With the start's state at its most, 48 units fit maxTxWork.
    assert!(5_024_500 + 9_900 * 50 <= r.max_tx_work);
}

fn vectors() -> J {
    let path = format!("{}/vectors/spec/vectors-merges.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &J) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn num(v: &J) -> u128 {
    v.as_u64().map(u128::from).or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap()
}

/// The most units an IDENTITY_MERGE asks for its list (P61, "The bound of
/// 48", the draft's "max", `merges::units_that_fit`): its step 9 bound plus
/// what a client adds within maxTxWork. With P65's row and wallet rules
/// (the pTDH preview with row 9's openings and the merges over it, as the
/// composed table will hold them before the pTDH row), sixteen entries of
/// keyType 6 (entry 0 and fifteen of q's)
/// and the start's state at its most with p's PtdhHolder fit 41 units; with
/// identity policies too, q's policy read and its record new under p at
/// their most (48,264 + 206,000), 37; and where rule version 12's
/// validator seat runs, its fifteen reads at the start too (55,500), 36:
/// a client's own until rule version 14, the bound's from it
/// (`seat_admission::merge_extra`), so the client adds none there and
/// still 36 fit; counted twice, 35.
/// Sixteen of keyType 1 fit all 48.
/// Check 8's read of p's PtdhHolder (3,700) moves none of them: at 41 the
/// bound and the start's state are 5,990,600 of 6,000,000, 9,400 spare
/// (13,100 before it); at 37 with policies 5,984,864, 15,136 spare; sixteen
/// of keyType 1 at 48 with policies 5,979,864, 20,136 spare.
#[test]
fn the_most_units_a_list_fits() {
    let r = {
        let mut r = Rules::multisig_preview(NETWORK_ID_VALIDATOR_2);
        let mut d = Definition::of(&r);
        chain_tx::passkeys::open(&mut d);
        chain_tx::wallet_rules::open(&mut d);
        merges::open(&mut d);
        r.define(&d);
        r
    };
    assert!(r.ptdh() && r.wallet_policies());
    let pk = |role| SigEntry { role, key_type: 6, sig: vec![0; 64], proof: vec![0; 200] };
    let k1 = |role| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let passkeys: Vec<SigEntry> = std::iter::once(pk(0)).chain((0..15).map(|_| pk(5))).collect();
    let wallets: Vec<SigEntry> = std::iter::once(k1(0)).chain((0..15).map(|_| k1(5))).collect();
    let rpb = u64::from(r.state_ru_per_byte);
    let start = (merges::start_state_bytes(15, 15) + merges::START_BYTES_P65_HOLDER) * rpb;
    let policies = chain_tx::work::POLICY_READ_MAX + 4_120 * rpb;
    assert_eq!(policies, 254_264);
    let stored = chain_tx::work::Stored::most(&r);
    let o = IdentityMerge { from: Q, keep_handle: 0, max_units: 0 };
    let fit = |sigs: &[SigEntry], extra: u64| merges::units_that_fit(&o, sigs, &r, false, &stored, extra);
    assert_eq!(fit(&passkeys, start), Some(41));
    assert_eq!(fit(&passkeys, start + policies), Some(37));
    // Rule version 12's validator seat (P61, "Identity
    // validator seat: rule version 12", "When the seat goes"): the start
    // reads q's seat once for each of the fifteen wallets it moves, which a
    // client adds too.
    let seat = 15 * chain_tx::work::SEAT_UNBIND_READS * r.prices().read();
    assert_eq!(seat, 55_500);
    assert_eq!(fit(&passkeys, start + policies + seat), Some(36));
    // From rule version 14 the bound counts those reads itself
    // (`seat_admission::merge_extra`) where the seat runs, so a client adds
    // none: sixteen keyType-6 entries with policies still fit 36, and the
    // reads added again on top would leave 35.
    let seated = {
        let mut d = Definition::of(&r);
        chain_tx::validator_seat::open(&mut d);
        chain_tx::seat_admission::open(&mut d);
        let mut s = r.clone();
        s.define(&d);
        s
    };
    assert!(seated.seat_unbind_admission());
    assert_eq!(chain_tx::seat_admission::merge_extra(&seated), seat);
    let most = chain_tx::work::Stored::most(&seated);
    let fit_seated = |extra: u64| merges::units_that_fit(&o, &passkeys, &seated, false, &most, extra);
    assert_eq!(fit_seated(start + policies), Some(36));
    assert_eq!(fit_seated(start + policies + seat), Some(35), "the reads counted twice");
    assert_eq!(fit(&wallets, start), Some(48));
    assert_eq!(fit(&wallets, start + policies), Some(48));
    // At the most it fits, the bound and the extra stay within maxTxWork;
    // one unit more does not.
    let bound = |u: u16| {
        let op = Op::IdentityMerge(IdentityMerge { max_units: u, ..o });
        admission_bound_for(&op, false, &passkeys, &r, false, &stored).unwrap() + start
    };
    assert!(bound(41) <= r.max_tx_work && bound(42) > r.max_tx_work);
    assert_eq!((r.max_tx_work, bound(41), r.max_tx_work - bound(41)), (6_000_000, 5_990_600, 9_400));
    assert_eq!(bound(37) + policies, 5_984_864);
    let wallets_at = |u: u16| {
        let op = Op::IdentityMerge(IdentityMerge { max_units: u, ..o });
        admission_bound_for(&op, false, &wallets, &r, false, &stored).unwrap() + start + policies
    };
    assert_eq!(wallets_at(48), 5_979_864);
    // Nothing fits when the list alone is past maxTxWork.
    assert_eq!(fit(&passkeys, r.max_tx_work), None);
}

/// The two signed examples, decoded and checked through step 8: txId,
/// signers, size, the CE body, the type hashes and the merge's id.
#[test]
fn the_vectors_signed_examples() {
    let v = vectors();
    assert_eq!(v["networkId"], hex(&NETWORK_ID_VALIDATOR_2));
    let r = opened();
    for name in ["identityMerge", "identityMergeStep"] {
        let x = &v[name];
        let raw = bytes(&x["signedTx"]);
        assert_eq!(raw.len() as u64, x["size"].as_u64().unwrap(), "{name}");
        let a = admit(&raw, &r).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(hex(&a.tx_id), x["txId"], "{name}");
        let later = verify_signature(&a, None, &Native).unwrap();
        let signers = x["signers"].as_array().unwrap();
        assert_eq!(signers[0]["address"], hex(&a.signer_address().unwrap()), "{name}");
        for (s, got) in signers[1..].iter().zip(later.cosigners()) {
            assert_eq!(s["address"], hex(got), "{name}");
        }
        assert_eq!(later.cosigners().len() + 1, signers.len(), "{name}");
        for (s, e) in signers.iter().zip(&a.tx.signatures) {
            assert_eq!(s["role"].as_u64(), Some(u64::from(e.role)), "{name}");
        }
        let reg = chain_tx::schema::registry();
        let primary = reg.primary_type(a.tx.op_type, 1).unwrap();
        assert_eq!(hex(&reg.type_hash(primary)), x["typeHash"], "{name}");
        assert_eq!(hex(&reg.type_hash(&format!("{primary}Body"))), x["bodyTypeHash"], "{name}");
        assert_eq!(reg.encode_type(primary), x["encodeType"].as_str().unwrap(), "{name}");
        let ce = reg
            .encode_vec(
                &chain_tx::schema::Ty::Struct(reg.struct_names().find(|n| *n == format!("{primary}Body")).unwrap()),
                &a.tx.body,
            )
            .unwrap();
        assert_eq!(hex(&ce), x["ceBody"], "{name}");
        assert_eq!(u64::from(a.tx.header.rule_version), 10);
        let bound = admission_bound_for(
            &a.op,
            a.tx.header.principal == ZERO32,
            &a.tx.signatures,
            &r,
            false,
            &chain_tx::work::Stored::most(&r),
        )
        .unwrap();
        assert!(bound <= a.tx.header.max_work, "{name}: signed at or above its least maxWork");
    }
    let m = &v["identityMerge"];
    let tx_id: B32 = bytes(&m["txId"]).try_into().unwrap();
    assert_eq!(hex(&merges::merge_id(&tx_id)), m["mergeId"]);
    // A merge is of class POLICY (1.9): each side with a policy signs by its
    // POLICY rule.
    let a = admit(&bytes(&m["signedTx"]), &r).unwrap();
    assert_eq!(a.policy_class(), Some(chain_tx::shared::class::POLICY));
    assert_eq!(m["body"]["keepHandle"], 1);
    // The step signed at its least maxWork for 4 units, principal zero.
    let s = &v["identityMergeStep"];
    assert_eq!(s["header"]["maxWork"].as_u64(), Some(402_950));
}

/// The step-5 and step-8 cases, rebuilt from the signed example's entries
/// as vectors_merges.py builds them, each with the vector's code and
/// detail.
#[test]
fn the_vectors_signature_list_cases() {
    let v = vectors();
    let r = opened();
    let m = &v["identityMerge"];
    let raw = bytes(&m["signedTx"]);
    let signed = SignedTx::decode(&raw).unwrap();
    let sigs = signed.signatures.clone();
    let (s0, s2, s5a, s5b) = (sigs[0].clone(), sigs[1].clone(), sigs[2].clone(), sigs[3].clone());
    assert_eq!(sigs.len(), 5, "signed by every wallet of both sides");
    let with = |list: Vec<SigEntry>| SignedTx { signatures: list, ..signed.clone() };
    let on = |op_type: u16, body: chain_tx::schema::Value, list: Vec<SigEntry>| SignedTx {
        op_type,
        body,
        signatures: list,
        ..signed.clone()
    };
    let join = Op::IdentityJoin(IdentityJoin { wallet: [0x33; 20] });
    let mut short = s5a.clone();
    short.sig.truncate(64);
    let cases: Vec<(&str, SignedTx)> = vec![
        ("entry 0 alone", with(vec![s0.clone()])),
        // 1.3's order: entry 0's form before the list's length.
        ("entry 0 of role 2, alone: entry 0's fault first", with(vec![SigEntry { role: ROLE_COSIGNER, ..s0.clone() }])),
        ("no MERGE_SOURCE entry", with(vec![s0.clone(), s2.clone()])),
        ("role 2 after role 5", with(vec![s0.clone(), s5a.clone(), s2.clone()])),
        ("a role 3 entry", with(vec![s0.clone(), SigEntry { role: 3, ..s2.clone() }, s5a.clone()])),
        ("a 64-byte sig", with(vec![s0.clone(), s2.clone(), short])),
        (
            "a MERGE_SOURCE entry on IDENTITY_JOIN",
            on(code::IDENTITY_JOIN, join.to_value(), vec![s0.clone(), s5a.clone()]),
        ),
        (
            "roles 0, 2, 5 on RATING_SET: the role-5 entry, a role RATING_SET does not take, at its own item 3",
            on(code::RATING_SET, rating().to_value(), vec![s0.clone(), s2.clone(), s5a.clone()]),
        ),
        ("role 5 entries in descending order", with(vec![s0.clone(), s2.clone(), s5b.clone(), s5a.clone()])),
        ("one wallet twice as role 5", with(vec![s0.clone(), s2.clone(), s5a.clone(), s5a.clone()])),
        (
            "entry 0's wallet again as role 5",
            with(vec![s0.clone(), s2.clone(), SigEntry { role: ROLE_MERGE_SOURCE, ..s0.clone() }]),
        ),
        ("the list as signed", with(sigs.clone())),
        (
            "q's two lowest wallets only: step 5 and step 8 pass, step 9's side test refuses (below)",
            with(vec![s0.clone(), s2.clone(), s5a.clone(), s5b.clone()]),
        ),
    ];
    // Two cases of the pin's list (the reference, step 5's co-signers
    // on every operation that takes them) need lists signed for their own
    // operations, which the signed example's entries are not: they are
    // read by name here and replayed by a later test.
    let later = [
        "a co-signer on IDENTITY_KEEP, which takes none: item 2",
        "a co-signed IDENTITY_MERGE_STEP: entry 0 and a role 2 co-signer, admitted at step 5",
    ];
    let all = v["signatureList"].as_array().unwrap();
    assert!(later.iter().all(|n| all.iter().any(|x| x["case"] == *n)), "the later cases are the pin's");
    let listed: Vec<&J> = all.iter().filter(|x| !later.iter().any(|n| x["case"] == *n)).collect();
    assert_eq!(listed.len(), cases.len());
    assert_eq!(all.len(), cases.len() + later.len());
    for (x, (name, t)) in listed.into_iter().zip(cases) {
        assert_eq!(x["case"], name);
        let roles: Vec<u64> = t.signatures.iter().map(|s| u64::from(s.role)).collect();
        assert_eq!(x["roles"], serde_json::json!(roles), "{name}");
        let got = through_8(&t, &r).map(|_| ());
        let want_code = u16::from_str_radix(x["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let mut want = match want_code {
            0 => Ok(()),
            c => Err(Reject { code: c, detail: x["detail"].as_u64().unwrap() as u32 }),
        };
        // KNOWN DIVERGENCE by exact case: the pin's
        // reference checks each entry's role before the co-signer count and
        // names the role-5 entry, item 3; 0.31.2's step 5 counts the
        // co-signers first and names the first co-signer, item 2. Both
        // refuse 0x010F at step 5, so no block holds it; the order goes to
        // rule version 12.
        if name == "roles 0, 2, 5 on RATING_SET: the role-5 entry, a role RATING_SET does not take, at its own item 3" {
            assert_eq!(want, Err(Reject { code: 0x010F, detail: 0x200 << 16 | 3 }), "{name}: the pin's");
            want = Err(Reject { code: 0x010F, detail: 0x200 << 16 | 2 });
        }
        assert_eq!(got, want, "{name}");
    }
}

/// Step 9's test of one side (`merges::side_signed`), after each entry's
/// binding: with no policy every bound wallet signs (0x2115), with a 2-of-3
/// POLICY rule over the first three bound wallets its members and the
/// minimal-set rule (0x0205, 0x0212). The signed example passes both sides.
#[test]
fn the_vectors_side_tests() {
    let v = vectors();
    let addr = |j: &J| -> [u8; 20] { bytes(j).try_into().unwrap() };
    let cases = v["sides"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for c in cases {
        let name = c["case"].as_str().unwrap();
        let bound: Vec<[u8; 20]> = c["bound"].as_array().unwrap().iter().map(addr).collect();
        let entries: Vec<(usize, [u8; 20])> =
            c["entries"].as_array().unwrap().iter().map(|e| (e[0].as_u64().unwrap() as usize, addr(&e[1]))).collect();
        let policy = (c["policy"] == true).then(|| {
            let members = bound[..3]
                .iter()
                .map(|a| chain_tx::shared::PolicyMember {
                    kind: chain_tx::shared::MEMBER_WALLET,
                    id: chain_tx::hash::address_word(a),
                })
                .collect();
            chain_tx::shared::Policy::from_rules(members, vec![(chain_tx::shared::class::POLICY, k_of(2, 3))])
        });
        // The binding first, as signer resolution reads it, then the side.
        let got = match entries.iter().find(|(_, a)| !bound.contains(a)) {
            Some((e, _)) => Err(Reject::signatures(codes::KEY_NOT_BOUND, *e as u32 + 1)),
            None => merges::side_signed(&entries, bound.len() as u8, policy.as_ref()),
        };
        let want_code = u16::from_str_radix(c["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let want = match want_code {
            0 => Ok(()),
            code => Err(Reject { code, detail: c["detail"].as_u64().unwrap() as u32 }),
        };
        assert_eq!(got, want, "{name}");
    }
    // The signed example: p's two of two and q's three of three.
    let m = &v["identityMerge"];
    assert_eq!(m["sides"], serde_json::json!([[0, 0], [0, 0]]));
    assert_eq!((m["walletsOfP"].as_array().unwrap().len(), m["walletsOfQ"].as_array().unwrap().len()), (2, 3));
    assert_eq!(merges::not_all_signed(), Reject { code: codes::MERGE_NOT_ALL_SIGNED, detail: 0x200 << 16 });
}

/// Step 9's order across both sides (P61, "Who signs a merge"): every
/// entry's membership of its side's policy, in list order, before either
/// side's test, then p's test, then q's. With p's side a wallet short
/// (0x2115) and q's third entry no member of q's policy, the membership
/// refusal names q's entry.
#[test]
fn every_entrys_membership_comes_before_either_sides_test() {
    let v = vectors();
    let m = &v["identityMerge"];
    let addr = |j: &J| -> [u8; 20] { bytes(j).try_into().unwrap() };
    let ps: Vec<[u8; 20]> = m["walletsOfP"].as_array().unwrap().iter().map(addr).collect();
    let qs: Vec<[u8; 20]> = m["walletsOfQ"].as_array().unwrap().iter().map(addr).collect();
    assert_eq!((ps.len(), qs.len()), (2, 3));
    let member = |a: &[u8; 20]| chain_tx::shared::PolicyMember {
        kind: chain_tx::shared::MEMBER_WALLET,
        id: chain_tx::hash::address_word(a),
    };
    let q_policy = chain_tx::shared::Policy::from_rules(
        qs[..2].iter().map(member).collect(),
        vec![(chain_tx::shared::class::POLICY, k_of(2, 2))],
    );
    let p_short = vec![(0, ps[0])];
    let q_all: Vec<(usize, [u8; 20])> = qs.iter().enumerate().map(|(i, a)| (i + 1, *a)).collect();
    let wallets = (2, 3);
    assert_eq!(
        merges::sides_signed(&p_short, &q_all, wallets, (None, Some(&q_policy))),
        Err(Reject::signatures(codes::KEY_NOT_BOUND, 4)),
        "q's third entry, item 4, before p's side test"
    );
    // Its members alone: p's side test, first of the two.
    assert_eq!(
        merges::sides_signed(&p_short, &q_all[..2], wallets, (None, Some(&q_policy))),
        Err(merges::not_all_signed())
    );
    // p's whole side: q's POLICY rule unmet by one member.
    let p_all = vec![(0, ps[0]), (1, ps[1])];
    assert_eq!(
        merges::sides_signed(&p_all, &q_all[..1], wallets, (None, Some(&q_policy))),
        Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0))
    );
    assert_eq!(merges::sides_signed(&p_all, &q_all[..2], wallets, (None, Some(&q_policy))), Ok(()));
}

/// The vectors' wallet rules (`walletRules`): step 9 for
/// an entry whose wallet has a policy (1.29's order,
/// `merges::entry_wallet_test`), under the reference's two policies: the
/// phone P and the backup B WALLET members and R a HELPER, POLICY any of P
/// and B, MONEY all of them, RECOVERY B and R; and a POLICY rule of 2 of 3
/// WALLET members. A helper key at entry 0 or later and a key that is no
/// member, 0x0205 at the entry's item; a tip by P, which meets POLICY but
/// not MONEY, 0x0213 naming header field 15; P with no tip and on safety
/// lane 8, admitted; the 2-of-3 rule at entry 0 and later, 0x2212.
#[test]
fn the_vectors_wallet_rules_cases() {
    use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
    let v = vectors();
    let (kp, kb, kr) = ([0xC0; 20], [0xC1; 20], [0xC2; 20]);
    let member = |kind: u8, a: [u8; 20]| PolicyMember { kind, id: chain_tx::hash::address_word(&a) };
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let of = |op: u8, inputs: Vec<u8>, arg: Vec<u8>| PolicyNode::new(op, inputs, arg);
    let w1 = chain_tx::wallet_rules::WalletPolicy::from_rules(
        vec![member(MEMBER_WALLET, kp), member(MEMBER_WALLET, kb), member(MEMBER_HELPER, kr)],
        vec![
            (class::MONEY, vec![m(0), m(1), of(node::ALL, vec![0, 1], vec![])]),
            (class::POLICY, vec![m(0), m(1), of(node::ANY, vec![0, 1], vec![])]),
            (class::RECOVERY, vec![m(1), m(2), of(node::ALL, vec![0, 1], vec![])]),
        ],
        0,
        7,
    );
    let w2 = chain_tx::wallet_rules::WalletPolicy::from_rules(
        vec![member(MEMBER_WALLET, kp), member(MEMBER_WALLET, kb), member(MEMBER_WALLET, kr)],
        vec![(class::POLICY, vec![m(0), m(1), m(2), of(node::AT_LEAST, vec![0, 1, 2], vec![2])])],
        0,
        7,
    );
    let cases = [(&w1, kr), (&w1, kr), (&w1, [0xee; 20]), (&w1, kp), (&w1, kp), (&w1, kp), (&w2, kp), (&w2, kb)];
    let listed = v["walletRules"].as_array().unwrap();
    assert_eq!(listed.len(), cases.len());
    let (e0, _, _) = sides();
    for (x, (pol, key)) in listed.iter().zip(cases) {
        let h = TxHeader {
            nonce_lane: x["lane"].as_u64().unwrap() as u32,
            tip_per_ru: u128::from(x["tip"].as_u64().unwrap()),
            ..header(&e0)
        };
        let t = tx(h, &merge_op(0), &[(ROLE_SIGNER, &e0)]);
        let a = chain_tx::envelope::Admitted { tx_id: t.tx_id().unwrap(), op: merge_op(0), size: 0, tx: t };
        let entry = x["entry"].as_u64().unwrap() as usize;
        let got = merges::entry_wallet_test(pol, false, &a, entry, &key).err().map_or((0, 0), |r| (r.code, r.detail));
        let code = u16::from_str_radix(x["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        assert_eq!(got, (code, x["detail"].as_u64().unwrap() as u32), "{}", x["case"]);
    }
}

/// 1.29's "One key signs once" over a merge's whole list (the network
/// draft A's step 8): one P-256 key as a keyType 5 entry (keyDesc5) and as
/// a passkey's keyType 6 entry (keyDesc6) is one signer, though its two key
/// addresses differ. The second, entry 2, is refused 0x010F at item 3 as
/// step 8 proves it, before the order's pass; another key passes step 8.
/// And entry by entry: a bad signature on an earlier entry is refused
/// before a later entry repeats a key.
#[test]
fn one_p256_key_signs_a_merge_once() {
    use chain_tx::testing::{P256Wallet, Passkey};
    let mut r = opened();
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    r.define(&d);
    let (e0, _, _) = sides();
    let raw = P256Wallet::from_seed(b"P61 merge one key");
    let same = Passkey::new(b"P61 merge one key", "6529.io");
    let other = Passkey::new(b"P61 merge another key", "6529.io");
    assert_ne!(raw.address(), same.address(), "two key addresses of one key");
    let by_raw = |id: &B32| raw.entry(id);
    let by_same = |id: &B32| same.entry(id);
    let by_other = |id: &B32| other.entry(id);
    type Entry<'a> = (u8, &'a dyn Fn(&B32) -> SigEntry);
    let signed = |list: &[Entry<'_>]| {
        let mut t = tx(header(&e0), &merge_op(0), &[(ROLE_SIGNER, &e0)]);
        let id = t.tx_id().unwrap();
        t.signatures = std::iter::once(e0.entry(&id))
            .chain(list.iter().map(|(role, f)| SigEntry { role: *role, ..f(&id) }))
            .collect();
        t
    };
    let five_six: [Entry<'_>; 2] = [(ROLE_MERGE_SOURCE, &by_raw), (ROLE_MERGE_SOURCE, &by_same)];
    assert_eq!(through_8(&signed(&five_six), &r), Err(item(3)), "keyDesc5, then keyDesc6 of the same Q");
    let six_five: [Entry<'_>; 2] = [(ROLE_MERGE_SOURCE, &by_same), (ROLE_MERGE_SOURCE, &by_raw)];
    assert_eq!(through_8(&signed(&six_five), &r), Err(item(3)), "keyDesc6, then keyDesc5");
    let mut two: [Entry<'_>; 2] = [(ROLE_MERGE_SOURCE, &by_raw), (ROLE_MERGE_SOURCE, &by_other)];
    if raw.address() > other.address() {
        two.reverse();
    }
    assert!(through_8(&signed(&two), &r).is_ok(), "two keys");
    // A bad signature on entry 2, then entry 3 repeats entry 1's key: the
    // bad signature, at item 3, first.
    let bad = |id: &B32| {
        let mut e = other.entry(id);
        e.sig[10] ^= 1;
        e
    };
    let three: [Entry<'_>; 3] =
        [(ROLE_MERGE_SOURCE, &by_raw), (ROLE_MERGE_SOURCE, &bad), (ROLE_MERGE_SOURCE, &by_same)];
    let got = through_8(&signed(&three), &r).unwrap_err();
    assert_eq!((got.code, got.detail), (codes::BAD_SIGNATURE, item(3).detail), "{got:?}");
}

/// The merge vectors' `entry0KeyAgain` cases (the reference, 1.32:
/// from rule version 11 a merge entry may not repeat entry 0's key): W's
/// policy lets K alone meet POLICY, and K signs entry 0 for W, then again as
/// role 2 or as role 5. Step 8's order pass over the addresses the entries'
/// signatures recover holds them to W alone at rule version 10
/// (`merges::check_order`) and to W and K from 11 (`check_order_in`, entry
/// 0's own key as `envelope::verify_signature_in` hands it on). The P-256
/// form of the list fails the one-key rule first under both (`OneKeyOnce`).
#[test]
fn the_vectors_entry_0_key_again() {
    use chain_tx::envelope::OneKeyOnce;
    let v = vectors();
    let cases = v["entry0KeyAgain"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    let verdict = |r: Result<(), Reject>| match r {
        Ok(()) => ("0x0000".to_string(), 0),
        Err(r) => (format!("0x{:04X}", r.code), u64::from(r.detail)),
    };
    let want = |x: &J| (x["code"].as_str().unwrap().to_string(), x["detail"].as_u64().unwrap());
    let a20 = |x: &J| -> [u8; 20] { bytes(x).try_into().unwrap() };
    for c in &cases[..2] {
        let id: B32 = bytes(&c["txId"]).try_into().unwrap();
        let (w, k) = (a20(&c["wallet"]), a20(&c["key"]));
        let sigs = c["signatures"].as_array().unwrap();
        let addrs: Vec<[u8; 20]> = sigs
            .iter()
            .map(|s| chain_tx::sig::recover_secp256k1(&id, bytes(&s["sig"]).as_slice().try_into().unwrap()).unwrap())
            .collect();
        assert_eq!(addrs[0], k, "{}: entry 0 is K", c["case"]);
        assert_ne!(k, w);
        let later: Vec<(u8, [u8; 20])> =
            sigs.iter().zip(&addrs).skip(1).map(|(s, a)| (s["role"].as_u64().unwrap() as u8, *a)).collect();
        assert!(later.iter().any(|(_, a)| *a == k), "{}: K again", c["case"]);
        assert_eq!(verdict(merges::check_order(&w, &later)), want(&c["ruleVersion10"]), "{}", c["case"]);
        assert_eq!(verdict(merges::check_order_in(&w, Some(&k), &later)), want(&c["ruleVersion11"]), "{}", c["case"]);
    }
    let p256 = &cases[2];
    assert_eq!(p256["keyTypes"], serde_json::json!([5, 5]));
    let mut q = [0xa1; 33];
    q[0] = 0x02;
    for rv in ["ruleVersion10", "ruleVersion11"] {
        let mut once = OneKeyOnce::default();
        let got = once.key(Some(q), 1).and_then(|()| once.key(Some(q), 2));
        assert_eq!(verdict(got), want(&p256[rv]), "{}", p256["case"]);
    }
}

/// The merge vectors' one-key cases (`oneKeyOnce`) at
/// the level of each entry's key, as the reference states them: entries as
/// (keyType, Q, signature good), each signature first (0x0201, its item),
/// then the shared rule for it before the next entry
/// (`envelope::OneKeyOnce::key`, 0x010F naming the later entry).
#[test]
fn the_vectors_one_key_once_cases() {
    use chain_tx::envelope::OneKeyOnce;
    let v = vectors();
    let mut qa = [0xa1; 33];
    qa[0] = 0x02;
    let mut qb = [0xb2; 33];
    qb[0] = 0x03;
    let (a, b) = (Some(qa), Some(qb));
    // (keyType, Q, signature good)
    type Entry = (u8, Option<[u8; 33]>, bool);
    let cases: [&[Entry]; 5] = [
        &[(1, None, true), (5, a, true), (6, a, true)],
        &[(6, a, true), (6, a, true)],
        &[(5, a, true), (1, None, true), (5, b, true), (6, a, true)],
        &[(5, a, true), (6, b, true), (1, None, true)],
        &[(5, a, true), (6, b, false), (6, a, true)],
    ];
    let listed = v["oneKeyOnce"].as_array().unwrap();
    assert_eq!(listed.len(), cases.len());
    for (x, list) in listed.iter().zip(cases) {
        let kinds: Vec<u64> = list.iter().map(|(k, _, _)| u64::from(*k)).collect();
        let good: Vec<u64> = list.iter().map(|(_, _, g)| u64::from(*g)).collect();
        assert_eq!(
            (x["keyTypes"].clone(), x["goodSignatures"].clone()),
            (serde_json::json!(kinds), serde_json::json!(good))
        );
        let mut once = OneKeyOnce::default();
        let got = list
            .iter()
            .enumerate()
            .try_for_each(|(e, (_, q, ok))| match ok {
                false => Err(Reject::signatures(codes::BAD_SIGNATURE, e as u32 + 1)),
                true => once.key(*q, e + 1),
            })
            .err()
            .map_or((0, 0), |r| (r.code, r.detail));
        let code = u16::from_str_radix(x["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        assert_eq!(got, (code, x["detail"].as_u64().unwrap() as u32), "{}", x["case"]);
    }
}

/// The vectors' prices under wallet rules (`prices.walletRules`, the network
/// draft B): each entry after entry 0 adds its wallet's AccountPolicy read,
/// 9,800 an entry (`merges::per_entry_in`); with none of P65's row the least
/// maxWork with two entries and no unit is 562,800, with sixteen at 48
/// units 5,080,000; and sixteen passkey entries (keyType 6) fit 43 units
/// with the start's state at its most (`merges::units_that_fit`).
#[test]
fn the_vectors_wallet_rules_prices() {
    let v = vectors();
    let w = &v["prices"]["walletRules"];
    let r = {
        let mut r = priced();
        let mut d = Definition::of(&r);
        chain_tx::wallet_rules::open(&mut d);
        r.define(&d);
        r
    };
    assert!(r.wallet_policies() && !r.ptdh());
    assert_eq!(u128::from(merges::per_entry_in(&r)), num(&w["perEntry"]));
    let sig = |role, key_type: u8| SigEntry {
        role,
        key_type,
        sig: vec![0; if key_type == 1 { 65 } else { 64 }],
        proof: vec![],
    };
    let list =
        |n: usize, kt: u8| -> Vec<SigEntry> { std::iter::once(sig(0, kt)).chain((1..n).map(|_| sig(5, kt))).collect() };
    let bound = |units: u16, n: usize| u128::from(admission_bound(&merge_op(units), &list(n, 1), &r, false).unwrap());
    assert_eq!(bound(0, 2), num(&w["leastMaxWork2at0"]));
    assert_eq!(bound(48, 16), num(&w["leastMaxWork16at48"]));
    let start = merges::start_state_bytes(15, 15) * u64::from(r.state_ru_per_byte);
    let o = IdentityMerge { from: Q, keep_handle: 0, max_units: 0 };
    let most = merges::units_that_fit(&o, &list(16, 6), &r, false, &chain_tx::work::Stored::most(&r), start);
    assert_eq!(most.map(u128::from), Some(num(&w["passkeys16MostUnits"])));
}

#[test]
fn the_vectors_reserve_and_prices() {
    let v = vectors();
    let r = priced();
    let res = &v["reserve"];
    let fee = merges::unit_fee(16_000_000_000).unwrap();
    assert_eq!(fee, num(&res["unitFee"]));
    assert_eq!(u128::from(merges::units_most(10, 10, 1, 0, 13)), num(&res["U"]));
    assert_eq!(merges::reserve_of(103, fee), Some(num(&res["reserve"])));
    let p = &v["prices"];
    let sig = |role| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let list = |n: usize| -> Vec<SigEntry> { std::iter::once(sig(0)).chain((1..n).map(|_| sig(5))).collect() };
    let per = merges::per_entry(r.prices());
    assert_eq!(u128::from(admission_op_work(&merge_op(0), &r).unwrap() + per), num(&p["admission2"]));
    for (n, units, k) in [
        (2, 0, "leastMaxWork2at0"),
        (2, 48, "leastMaxWork2at48"),
        (16, 0, "leastMaxWork16at0"),
        (16, 48, "leastMaxWork16at48"),
    ] {
        assert_eq!(u128::from(admission_bound(&merge_op(units), &list(n), &r, false).unwrap()), num(&p[k]), "{k}");
    }
    assert_eq!(u128::from(merges::start_state_bytes(15, 15)), num(&p["startStateBytes"]));
    assert_eq!(u128::from(merges::START_BYTES_MERGE_RECORD), num(&p["mergeWorkBytes"]));
    // The P65 unit at the pTDH row's prices, with the merges opened over it:
    // its price, its weight in the reserve and U with two grants of q.
    let pt = over_ptdh();
    // What P65's row adds to the admission opWork: q's PtdhHolder at check
    // 7, p's at check 8 and the 15 moved wallets' mask reads.
    let p65 = admission_op_work(&merge_op(0), &pt).unwrap() - admission_op_work(&merge_op(0), &r).unwrap();
    assert_eq!(u128::from(p65), num(&p["p65Admission"]));
    let w = merges::p65_weight(pt.prices());
    assert_eq!(u128::from(merges::p65_unit(pt.prices())), num(&p["p65UnitRu"]));
    assert_eq!(u128::from(w), num(&p["p65UnitWeight"]));
    assert_eq!(u128::from(merges::units_most(10, 10, 1, 2, w)), num(&p["uWithP65"]));
    let st = |m| Op::IdentityMergeStep(IdentityMergeStep { into: Q, max_units: m });
    let stored = chain_tx::work::Stored::most(&r);
    for (m, k) in [(1, "stepLeastMaxWork1"), (48, "stepLeastMaxWork48")] {
        assert_eq!(
            u128::from(admission_bound_for(&st(m), false, &[sig(0)], &r, false, &stored).unwrap()),
            num(&p[k]),
            "{k}"
        );
    }
    // Rule set L's basis, which no rule set prices a merge at: the
    // section's figure, pinned as the vector gives it.
    assert_eq!(num(&p["admissionL2"]), 22_300 + 1_000 + 16 * 500 + 15 * 4_000);
}

/// The identity family's classes in 1.29's table (`wallet_rules::wallet_op`):
/// IDENTITY_MERGE POLICY; IDENTITY_MERGE_STEP, a plain statement's SET and
/// a REMOVE EVERYDAY; a claim type's SET (0x8000 and up) POLICY.
#[test]
fn the_identity_familys_wallet_classes() {
    use chain_tx::statements::{ProfileStatementRemove, ProfileStatementSet};
    use chain_tx::wallet_rules::{wallet_op, WalletOp};
    let cur = opened().currency_asset;
    assert_eq!(wallet_op(&merge_op(0), 0, &cur), Some(WalletOp::Policy));
    let set =
        |statement_type| ProfileStatementSet { slot: 1, expected_version: 0, statement_type, content_hash: [1; 32] };
    for op in [
        Op::IdentityMergeStep(IdentityMergeStep { into: Q, max_units: 1 }),
        Op::ProfileStatementSet(set(1)),
        Op::ProfileStatementSet(set(0x7FFF)),
        Op::ProfileStatementRemove(ProfileStatementRemove { slot: 1, expected_version: 1 }),
    ] {
        assert_eq!(wallet_op(&op, 0, &cur), Some(WalletOp::Everyday), "{op:?}");
    }
    for t in [0x8000, 0x8001, 0xFFFF] {
        assert_eq!(wallet_op(&Op::ProfileStatementSet(set(t)), 0, &cur), Some(WalletOp::Policy), "type 0x{t:04X}");
    }
}
