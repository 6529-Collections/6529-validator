//! The wallet's AccountPolicy at schemaVersion 2: its bytes both ways, the
//! lazy apply, and the largest value within 4.1's 4,096.

use super::*;
use chain_state::State;
use chain_tx::shared::{node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};

const W: [u8; 20] = [0x77; 20];

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

fn policy(limit: u128) -> WalletPolicy {
    policy_of(3, limit)
}

/// Members 1 and 2 wallets, 3 a helper, then wallets 4 to `n`, each at
/// the address of its number's bytes.
fn policy_of(n: u8, limit: u128) -> WalletPolicy {
    let kind = |i: u8| if i == 3 { MEMBER_HELPER } else { MEMBER_WALLET };
    let members = (1..=n).map(|i| PolicyMember { kind: kind(i), id: address_word(&[i; 20]) }).collect();
    let both = || vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    WalletPolicy::from_rules(
        members,
        vec![
            (class::MONEY, both()),
            (class::POLICY, both()),
            (class::RECOVERY, vec![m(1), m(2), PolicyNode::new(node::ANY, vec![0, 1], vec![])]),
            (class::EVERYDAY, vec![m(0)]),
        ],
        limit,
        7,
    )
}

/// Rule version 12's fence (`Fence`): W's own key a full member, a
/// HELPER or none, under the policy in force and a pending change's, and
/// the time from which the latter counts.
#[test]
fn the_fence_reads_the_policy_in_force_and_a_waiting_change() {
    let none = |own| fence(&fence_record(&W, own, None), &W);
    assert_eq!(none(Some(MEMBER_WALLET)), Fence::default(), "a full member: no fence");
    assert_eq!(none(Some(MEMBER_HELPER)), Fence { fenced: true, flip_ms: 0 }, "a helper only");
    assert_eq!(none(None), Fence { fenced: true, flip_ms: 0 }, "dropped");
    // A waiting change that fences: from its appliesAtMs.
    let f = fence(&fence_record(&W, Some(MEMBER_WALLET), Some((None, 500))), &W);
    assert_eq!(f, Fence { fenced: false, flip_ms: 500 });
    assert!(!f.at(499) && f.at(500) && f.at(501));
    // One that brings the key back as a full member: fenced until then.
    let g = fence(&fence_record(&W, Some(MEMBER_HELPER), Some((Some(MEMBER_WALLET), 500))), &W);
    assert_eq!(g, Fence { fenced: true, flip_ms: 500 });
    assert!(g.at(499) && !g.at(500));
    // One that leaves the fence as it is: no stamp.
    let h = fence(&fence_record(&W, None, Some((Some(MEMBER_HELPER), 500))), &W);
    assert_eq!(h, Fence { fenced: true, flip_ms: 0 });
    // Settled, the record holds the change in force and no stamp.
    let settled = settled(fence_record(&W, Some(MEMBER_WALLET), Some((None, 500))), 500).unwrap();
    assert_eq!(fence(&settled, &W), Fence { fenced: true, flip_ms: 0 });
    // No record: no fence.
    assert_eq!(fence_of(&State::new(), &W).unwrap(), Fence::default());
}

/// Every write of W's record keeps W's entry's fence from rule version
/// 12 (`put`'s `fences`): the entry written only when the fence moves,
/// and never before rule version 12.
#[test]
fn a_write_of_the_record_keeps_the_entrys_fence() {
    use crate::consensus::roster;
    use crate::typed::{CandidateAt, ValidatorAuth};
    let a = address_word(&W);
    let listed = || {
        let mut s = State::new();
        let va = ValidatorAuth { keys: 1, weight: 5, ..ValidatorAuth::default() };
        crate::typed::put(&mut s, &chain_state::keys::validator_auth(&a), &va).unwrap();
        roster::candidate_add(&mut s, &a, false, true).unwrap();
        s
    };
    let entry = |s: &State| crate::typed::get::<CandidateAt, _>(s, &chain_state::keys::candidate_at(0)).unwrap();
    let mut s = listed();
    assert_eq!(entry(&s).fence(), Fence::default(), "no record: no fence");
    put(&mut s, &W, &fence_record(&W, Some(MEMBER_WALLET), None), true).unwrap();
    assert_eq!(entry(&s).fence(), Fence::default(), "a first policy with W's key: none");
    put(&mut s, &W, &fence_record(&W, Some(MEMBER_HELPER), None), true).unwrap();
    assert_eq!(entry(&s).fence(), Fence { fenced: true, flip_ms: 0 }, "a helper only: fenced at once");
    put(&mut s, &W, &fence_record(&W, Some(MEMBER_HELPER), Some((Some(MEMBER_WALLET), 900))), true).unwrap();
    assert_eq!(entry(&s).fence(), Fence { fenced: true, flip_ms: 900 }, "a change bringing it back: stamped");
    // A change that replaces it, and one cancelled.
    put(&mut s, &W, &fence_record(&W, Some(MEMBER_HELPER), Some((None, 950))), true).unwrap();
    assert_eq!(entry(&s).fence(), Fence { fenced: true, flip_ms: 0 }, "replaced by one that keeps the fence");
    put(&mut s, &W, &fence_record(&W, Some(MEMBER_HELPER), None), true).unwrap();
    assert_eq!(entry(&s).fence(), Fence { fenced: true, flip_ms: 0 }, "cancelled");
    // The first change applied, a second one waits: the stamp is the
    // second's.
    let first = settled(fence_record(&W, Some(MEMBER_HELPER), Some((Some(MEMBER_WALLET), 900))), 900).unwrap();
    put(&mut s, &W, &first, true).unwrap();
    assert_eq!(entry(&s).fence(), Fence::default(), "the first in force: unfenced");
    let second = WalletRecord { pending: fence_record(&W, Some(MEMBER_WALLET), Some((None, 2_000))).pending, ..first };
    put(&mut s, &W, &second, true).unwrap();
    assert_eq!(entry(&s).fence(), Fence { fenced: false, flip_ms: 2_000 }, "the second's stamp");
    assert_eq!(entry(&s).fence(), fence_of(&s, &W).unwrap(), "the record's fence");
    // A write that moves no fence leaves the entry as it was, and before
    // rule version 12 nothing moves it.
    let before = s.roots();
    put(&mut s, &W, &second, true).unwrap();
    assert_eq!(s.roots(), before, "no move, no write");
    let mut old = listed();
    put(&mut old, &W, &fence_record(&W, None, None), false).unwrap();
    assert_eq!(entry(&old).fence(), Fence::default(), "before rule version 12");
}

#[test]
fn the_record_round_trips() {
    let full = WalletRecord {
        policy: policy(100),
        pending: Some(WalletPending { kind: PendingPolicy::RECOVERY, policy: policy(50), applies_at_ms: 9 }),
        seq: 4,
        locks: LockRecord {
            lock: Some(Lock { locker: [2; 20], confirmed: true, since_ms: 5, lapse_at_ms: 6 }),
            cooldown: vec![([1; 20], 7), ([3; 20], 8)],
        },
        last_solo_stop_ms: 11,
    };
    for rec in [WalletRecord::first(policy(1)), full] {
        let mut s = State::new();
        put(&mut s, &W, &rec, false).unwrap();
        assert_eq!(record(&s, &W).unwrap(), Some(rec.clone()));
        let bytes = s.get(&key(&W)).unwrap().unwrap();
        assert_eq!(records::schema_version_of(&bytes), Some(SCHEMA_VERSION));
        assert_eq!(record_bytes(&s, &W).unwrap(), Some(bytes.len()));
    }
    assert_eq!(record(&State::new(), &W).unwrap(), None);
}

#[test]
fn a_due_recovery_moves_in_and_ends_the_lock() {
    let rec = WalletRecord {
        policy: policy(100),
        pending: Some(WalletPending { kind: PendingPolicy::RECOVERY, policy: policy(50), applies_at_ms: 10 }),
        seq: 3,
        locks: LockRecord {
            lock: Some(Lock { locker: [2; 20], confirmed: false, since_ms: 1, lapse_at_ms: 2 }),
            cooldown: vec![],
        },
        last_solo_stop_ms: 0,
    };
    // Before: pending, and the lock held past its lapse by the recovery.
    assert!(rec.recovery_pending(9) && rec.hold(9) && rec.locked(9));
    assert_eq!(settled(rec.clone(), 9).unwrap(), rec);
    // At its date: in force, seq + 1, unlocked.
    let after = settled(rec, 10).unwrap();
    assert_eq!((after.policy.daily_limit, after.seq, after.pending.clone(), after.locks.lock), (50, 4, None, None));
    // A due WEAKENING keeps the lock.
    let weak = WalletRecord {
        pending: Some(WalletPending { kind: PendingPolicy::WEAKENING, policy: policy(50), applies_at_ms: 10 }),
        ..after.clone()
    };
    let mut locked = weak.clone();
    locked.locks.lock = Some(Lock { locker: [1; 20], confirmed: true, since_ms: 1, lapse_at_ms: 2 });
    assert!(settled(locked, 10).unwrap().locks.lock.is_some());
}

#[test]
fn the_largest_record_fits_4_1() {
    // Sixteen members and 96 nodes would pass MAX_POLICY2_BYTES; the
    // bound is the arithmetic of `wallet_rules::MAX_POLICY2_BYTES`: the
    // record's fixed part is 520 bytes over two policies.
    let rec = WalletRecord {
        policy: policy_of(16, 100),
        pending: Some(WalletPending { kind: PendingPolicy::WEAKENING, policy: policy_of(16, 50), applies_at_ms: 9 }),
        seq: 1,
        locks: LockRecord {
            lock: Some(Lock { locker: [2; 20], confirmed: false, since_ms: 5, lapse_at_ms: 6 }),
            cooldown: (1..=16u8).map(|i| ([i; 20], u64::from(i))).collect(),
        },
        last_solo_stop_ms: 7,
    };
    let mut s = State::new();
    put(&mut s, &W, &rec, false).unwrap();
    assert_eq!(record(&s, &W).unwrap(), Some(rec.clone()), "sixteen members' entries all kept");
    let len = s.get(&key(&W)).unwrap().unwrap().len();
    let p = policy_of(16, 100).encode().unwrap().len();
    assert_eq!(len, 2 * p + 520, "two policies and the fixed part");
    const { assert!(2 * wr::MAX_POLICY2_BYTES + 520 <= 4_096) };
    assert_eq!(2 * wr::MAX_POLICY2_BYTES as u64 + 520, wr::WALLET_POLICY_VALUE_MAX_BYTES);
}

#[test]
fn a_write_keeps_the_cooldown_entries_of_members_only() {
    // The spec judge's M1: an address the policy in force does not name,
    // of either kind, leaves `lockCooldown` at the record's next write.
    let mut rec = WalletRecord::first(policy(1));
    rec.locks.cooldown = vec![([1; 20], 7), ([3; 20], 8), ([9; 20], 9)];
    let mut s = State::new();
    put(&mut s, &W, &rec, false).unwrap();
    let kept = record(&s, &W).unwrap().unwrap();
    assert_eq!(kept.locks.cooldown, vec![([1; 20], 7), ([3; 20], 8)], "the helper kept, the stranger dropped");
    // Seventeen entries do not encode; cut to the members they do.
    rec.policy = policy_of(16, 1);
    rec.locks.cooldown = (1..=17u8).map(|i| ([i; 20], u64::from(i))).collect();
    put(&mut s, &W, &rec, false).unwrap();
    assert_eq!(record(&s, &W).unwrap().unwrap().locks.cooldown.len(), 16);
}

/// The strict reading (chain-tx's `wallet_record`): `record_in`,
/// `in_force_in` and `bucket_in` read a record `put` wrote as `record` and
/// `bucket` do, refuse one that can't be W's (0x0219) where the old
/// readers stop the block, and read as the old readers without the flag. A
/// state that can't give the value stops the block under either.
#[test]
fn the_strict_reading_refuses_what_cant_be_a_wallets_record() {
    let plain = Rules::row9_preview([7; 32]);
    let strict = wallet_record::opened(plain.clone());
    let rec = WalletRecord::first(policy(100));
    let mut s = State::new();
    put(&mut s, &W, &rec, false).unwrap();
    record_spend(&mut s, &W, Bucket { used: 3, at_ms: 4 }).unwrap();
    for r in [&strict, &plain] {
        assert_eq!(record_in(&s, r, &W).unwrap(), Some(rec.clone()));
        assert_eq!(in_force_in(&s, r, &W, 5).unwrap(), Some(rec.clone()));
        assert_eq!(bucket_in(&s, r, &W).unwrap(), Bucket { used: 3, at_ms: 4 });
        assert_eq!(record_in(&State::new(), r, &W).unwrap(), None);
        assert_eq!(bucket_in(&State::new(), r, &W).unwrap(), Bucket::default());
    }
    // A record and a bucket cut short.
    let bytes = s.get(&key(&W)).unwrap().unwrap();
    let spend_key = keys::everyday_spend(&address_word(&W));
    let spend = s.get(&spend_key).unwrap().unwrap();
    let mut cut = State::new();
    cut.set(&key(&W), bytes[..bytes.len() - 1].to_vec()).unwrap();
    cut.set(&spend_key, spend[..spend.len() - 1].to_vec()).unwrap();
    assert_eq!(record_in(&cut, &strict, &W), Err(Fail::Rule(wallet_record::unreadable())));
    assert_eq!(in_force_in(&cut, &strict, &W, 5), Err(Fail::Rule(wallet_record::unreadable())));
    assert_eq!(bucket_in(&cut, &strict, &W), Err(Fail::Rule(wallet_record::unreadable())));
    assert_eq!(record_in(&cut, &plain, &W), Err(Fail::Stop(record(&cut, &W).unwrap_err())));
    assert_eq!(bucket_in(&cut, &plain, &W), Err(Fail::Stop(bucket(&cut, &W).unwrap_err())));
    assert!(wallet_rule_met_in(&cut, &strict, &W, &[W], class::MONEY, 5).is_err_and(|f| matches!(f, Fail::Rule(_))));
    assert!(wallet_rule_met(&cut, &W, &[W], class::MONEY, 5).is_err());
    // A seq no change can follow: refused, though it decodes.
    let mut last = State::new();
    put(&mut last, &W, &WalletRecord { seq: u64::MAX, ..rec.clone() }, false).unwrap();
    assert_eq!(record_in(&last, &strict, &W), Err(Fail::Rule(wallet_record::unreadable())));
    assert_eq!(record_in(&last, &plain, &W).unwrap().map(|r| r.seq), Some(u64::MAX));
    // A witness without W's record stops the block under either reading.
    let only: std::collections::BTreeSet<Vec<u8>> = [spend_key].into();
    let w = s.witness(&only);
    for r in [&strict, &plain] {
        let gap = |f: &Fail| matches!(f, Fail::Stop(ExecError::State(AccessError::State(e))) if e.stops_block());
        assert!(record_in(&w, r, &W).is_err_and(|f| gap(&f)), "{:?}", record_in(&w, r, &W));
    }
}

/// The spec's `memberPolicyReads` (vectors-passkeys.json): the records the
/// policy-on-member checks read, each charged at the read price, and what
/// each decides: IDENTITY_JOIN's joiner (`check_joiner`), an identity's
/// POLICY_SET or RECOVERY_START (`check_identity_members`, then for a first
/// policy `check_first_identity_policy`), a wallet's first POLICY_SET
/// (`named_by_identity_policy`).
#[test]
fn the_spec_member_policy_reads() {
    use crate::handlers::testkit::{BLOCK, NO_ORDINAL, NO_TDH, TX_ID};
    use chain_tx::shared::Policy;
    use chain_tx::versions::Definition;
    let text = include_str!("../../../chain-tx/vectors/spec/vectors-passkeys.json");
    let v: serde_json::Value = serde_json::from_str(text).expect("vectors-passkeys.json");
    let mut rules = Rules::multisig_preview([1; 32]);
    let mut d = Definition::of(&rules);
    chain_tx::passkeys::open(&mut d);
    wr::open(&mut d);
    rules.define(&d);
    let params = crate::params::Params::new(rules);
    let read = params.prices().read();
    let x: B32 = [0x58; 32];
    let wallet = |i: u8| [0x30 + i; 20];
    let key_id = |i: u8| [0xc0 + i; 32];
    let identity = |s: &mut State, bound: &[[u8; 20]]| {
        let pr = crate::typed::Principal { kind: 1, status: 1, anchor: bound[0], ..Default::default() };
        crate::typed::put(s, &keys::principal(&x), &pr).unwrap();
        for w in bound {
            crate::membership::bind(s, &x, w, crate::membership::VIA_JOINED, 0, 1, false).unwrap();
        }
    };
    let with_policy = |s: &mut State, w: &[u8; 20]| put(s, w, &WalletRecord::first(policy(1)), false).unwrap();
    let rules_of = || vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])];
    let one_of = |member: PolicyMember| Policy::from_rules(vec![member], rules_of());
    let cases = v["memberPolicyReads"].as_array().expect("memberPolicyReads");
    assert_eq!(cases.len(), 9);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let inp = &c["inputs"];
        let mut s = State::new();
        let meter = crate::meter::Meter::unlimited();
        let header = chain_tx::header::TxHeader::default();
        let signer = crate::signer::Signer::PreIdentity { address: W };
        let cx = crate::handlers::Cx {
            header: &header,
            tx_id: &TX_ID,
            signer: &signer,
            block: &BLOCK,
            params: &params,
            tdh: &NO_TDH,
            rosters: &crate::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &NO_ORDINAL,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let got: Result<(), Fail> = match c["check"].as_str().unwrap() {
            "join" => {
                if inp["joiner_policy"].as_bool().unwrap() {
                    with_policy(&mut s, &W);
                }
                check_joiner(&s, &cx, &W)
            }
            "identity" => {
                let mut members = Vec::new();
                for (i, m) in inp["members"].as_array().unwrap().iter().enumerate() {
                    let (is_wallet, has_policy) = (m[0].as_bool().unwrap(), m[1].as_bool().unwrap());
                    let i = i as u8;
                    let id = if is_wallet { address_word(&wallet(i)) } else { key_id(i) };
                    if has_policy {
                        with_policy(&mut s, &wallet(i));
                    }
                    members.push(PolicyMember { kind: MEMBER_WALLET, id });
                }
                let new = Policy::from_rules(members, rules_of());
                let first = inp.get("bound").and_then(|b| b.as_array()).map(|bound| {
                    let ws: Vec<[u8; 20]> = (0..bound.len() as u8).map(|i| [0x50 + i; 20]).collect();
                    identity(&mut s, &ws);
                    for (w, p) in ws.iter().zip(bound) {
                        if p.as_bool().unwrap() {
                            with_policy(&mut s, w);
                        }
                    }
                });
                check_identity_members(&s, &cx, &new).and_then(|()| {
                    if first.is_some() {
                        check_first_identity_policy(&s, &cx, &x)
                    } else {
                        Ok(())
                    }
                })
            }
            "wallet" => {
                if inp["bound"].as_bool().unwrap() {
                    identity(&mut s, &[W]);
                    let names = inp["names_w"].as_bool().unwrap();
                    let other = PolicyMember { kind: MEMBER_WALLET, id: address_word(&[0x61; 20]) };
                    let named = PolicyMember { kind: MEMBER_WALLET, id: address_word(&W) };
                    let pol = one_of(if names { named } else { other });
                    let rec = crate::typed::AccountPolicy { policy: pol, pending: None, seq: 0 };
                    crate::policy::put(&mut s, &x, &rec).unwrap();
                }
                named_by_identity_policy(&s, &cx, &W).and_then(|named| match named {
                    true => Err(Fail::Rule(Reject::new(wr::POLICY_ON_MEMBER))),
                    false => Ok(()),
                })
            }
            o => panic!("{id}: {o}"),
        };
        assert_eq!(meter.op_work(), c["ru"].as_u64().unwrap(), "{id}: RU");
        assert_eq!(meter.op_work(), read * c["reads"].as_u64().unwrap(), "{id}: reads at {read}");
        match &c["expect"] {
            serde_json::Value::String(e) if e == "admitted" => assert!(got.is_ok(), "{id}: {got:?}"),
            e => {
                let hex = |k: &str| u32::from_str_radix(e[k].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                match got {
                    Err(Fail::Rule(r)) => {
                        assert_eq!((u32::from(r.code), r.detail), (hex("code"), hex("detail")), "{id}")
                    }
                    other => panic!("{id}: {other:?}"),
                }
            }
        }
    }
}

/// A wallet's first POLICY_SET whose identity's record is a wallet's own
/// rules (W bound to an address account holding them): from rule version
/// 11 (`fail_closed`) read as naming W, so refused 0x2212, never a stop;
/// below it the read stops, as before. No Principal sits at an address
/// word, so neither is reached.
#[test]
fn an_identity_record_of_wallet_rules_is_read_as_naming_w_from_rule_version_11() {
    use crate::handlers::testkit::{BLOCK, NO_ORDINAL, NO_TDH, TX_ID};
    let x = [0x5d; 20];
    let pa = address_word(&x);
    let mut s = State::new();
    let binding = crate::typed::AddressBinding { principal_id: pa, via: 1, ..Default::default() };
    crate::typed::put(&mut s, &keys::address_binding(&W), &binding).unwrap();
    put(&mut s, &x, &WalletRecord::first(policy(1)), false).unwrap();
    let ten = crate::params::Params::new(Rules::multisig_preview([1; 32]));
    let eleven = crate::params::Params::new(ten.rules.clone().with_fail_closed());
    let header = chain_tx::header::TxHeader::default();
    let signer = crate::signer::Signer::PreIdentity { address: W };
    let meter = crate::meter::Meter::unlimited();
    for (params, on) in [(&ten, false), (&eleven, true)] {
        let cx = crate::handlers::Cx {
            header: &header,
            tx_id: &TX_ID,
            signer: &signer,
            block: &BLOCK,
            params,
            tdh: &NO_TDH,
            rosters: &crate::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &NO_ORDINAL,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let r = named_by_identity_policy(&s, &cx, &W);
        if on {
            assert_eq!(r, Ok(true), "from rule version 11");
        } else {
            assert!(matches!(r, Err(Fail::Stop(_))), "below rule version 11, as before: {r:?}");
        }
    }
}
