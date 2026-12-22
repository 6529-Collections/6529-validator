//! TDH_ATTEST under real BLS (rule version 5, design 2.3): validator keys
//! sign `attestDigest` under the signature DST, the proposer aggregates,
//! and execution verifies the aggregate over the set keys of Roster(round)
//! through `keys::bls`, as a node does.

mod common;

use chain_exec::attest::{self, AttestCx, TdhAttest, CLASS_VERIFIED};
use chain_exec::consensus::{Refused, RosterEntry, RosterLists};
use chain_exec::daily::{self, ApplyContext, TdhDailyApply};
use chain_exec::typed::{self, Meta, Roster};
use chain_exec::{ExecError, Params};
use chain_state::{keys, State};
use chain_tx::codes::Reject;
use chain_tx::hash::{keccak256, B32};
use chain_tx::rules::{Rules, DAY_MS};
use common::bls::KeysBls;

const NID: B32 = [7; 32];
const DAY: u32 = 20_781;

struct Key {
    sk: blst::min_pk::SecretKey,
    entry: RosterEntry,
}

fn key(i: u8) -> Key {
    let ikm = keccak256(format!("tdh attest test key {i}").as_bytes());
    let k = ::keys::bls::SecretKey::from_ikm(&ikm).unwrap();
    let pubkey = k.public_key().to_bytes();
    let sk = blst::min_pk::SecretKey::from_bytes(::keys::test_utils::secret_bytes(&k).as_ref()).unwrap();
    let entry = RosterEntry {
        key_id: ::keys::digests::key_id(&pubkey),
        pubkey,
        account: [i; 32],
        weight: 25,
        first: false,
        active: true,
    };
    Key { sk, entry }
}

/// Four keys of 25, ascending by keyId as a roster list is.
struct List(Vec<Key>);

impl RosterLists for List {
    fn len(&self, _: u32) -> Result<u32, ExecError> {
        Ok(self.0.len() as u32)
    }
    fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
        Ok(self.0[i as usize].entry)
    }
}

fn list() -> List {
    let mut ks: Vec<Key> = (0..4).map(key).collect();
    ks.sort_by_key(|k| k.entry.key_id);
    List(ks)
}

/// The item signed by the keys at `idx`, each over the digest, aggregated.
fn signed(l: &List, item: &TdhDailyApply, idx: &[u32]) -> TdhAttest {
    let mut a = TdhAttest {
        day: DAY,
        round: DAY,
        day_root: attest::day_root(item),
        history_root: [0x4B; 32],
        history_count: 1_000,
        source_class: CLASS_VERIFIED,
        signers: attest::signers(4, idx).unwrap(),
        aggregate: [0; 96],
    };
    let digest = a.digest(&NID);
    let sigs: Vec<blst::min_pk::Signature> =
        idx.iter().map(|&i| l.0[i as usize].sk.sign(&digest, ::keys::bls::SIG_DST, &[])).collect();
    let refs: Vec<&blst::min_pk::Signature> = sigs.iter().collect();
    a.aggregate = blst::min_pk::AggregateSignature::aggregate(&refs, false).unwrap().to_signature().compress();
    a
}

fn params() -> Params {
    let rules =
        Rules { version: attest::TDH_AGREE_RULE_VERSION, tdh_agree_mode: 1, tdh_apply_from_ms: 0, ..Rules::v1(NID) };
    Params { activation_day: DAY - 100, ..Params::new(rules) }
}

fn state() -> State {
    let mut s = State::new();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY - 1 }).unwrap();
    let r = Roster { roster_root: [1; 32], keys: 4, accounts: 4, w: 100, x: 100, ..Roster::default() };
    typed::put(&mut s, &keys::roster(DAY), &r).unwrap();
    s
}

fn item() -> TdhDailyApply {
    TdhDailyApply {
        cycle_day: DAY,
        boundary: u64::from(DAY) * 86_400,
        wallet_root: [3; 32],
        ..TdhDailyApply::default()
    }
}

#[test]
fn a_real_aggregate_passes_the_bar_and_the_day_applies() {
    let (l, p, mut s, h) = (list(), params(), state(), item());
    let t = u64::from(DAY) * DAY_MS + 1_800_000;
    let cx = AttestCx { params: &p, time_ms: t, bls: &KeysBls, rosters: &l };
    // Three of four keys, 75 of 100: past 2/3.
    let a = signed(&l, &h, &[0, 2, 3]);
    let ran = attest::apply_attests(&mut s, &[a], &cx).unwrap().unwrap();
    assert!(ran.items[0].passed && ran.items[0].history_passed);
    assert_eq!(ran.items[0].counted, 75);
    daily::apply(&mut s, &h.system_item(), &ApplyContext { params: &p, time_ms: t }).unwrap();
    let hist = typed::get::<typed::TdhHistory, _>(&s, &keys::tdh_history(DAY)).unwrap();
    assert_eq!((hist.history_root, hist.history_count), ([0x4B; 32], 1_000));
}

#[test]
fn a_real_aggregate_over_other_keys_or_digest_fails() {
    let (l, p, h) = (list(), params(), item());
    let t = u64::from(DAY) * DAY_MS + 1_800_000;
    let cx = AttestCx { params: &p, time_ms: t, bls: &KeysBls, rosters: &l };
    let sig_fails = Err(Refused { item: 0, reject: Reject::new(attest::code::SIGNATURE) });
    // Signed by 0, 2, 3 but naming 0, 1, 3.
    let mut a = signed(&l, &h, &[0, 2, 3]);
    a.signers = attest::signers(4, &[0, 1, 3]).unwrap();
    assert_eq!(attest::apply_attests(&mut state(), &[a], &cx).unwrap(), sig_fails);
    // Signed for another network.
    let mut b = signed(&l, &h, &[0, 1]);
    let other = Params { rules: Rules { network_id: [8; 32], ..p.rules.clone() }, ..p.clone() };
    let cx2 = AttestCx { params: &other, ..cx };
    assert_eq!(attest::apply_attests(&mut state(), &[b.clone()], &cx2).unwrap(), sig_fails);
    // A signature that doesn't decode.
    b.aggregate = [0xFF; 96];
    assert_eq!(attest::apply_attests(&mut state(), &[b], &cx).unwrap(), sig_fails);
}

/// The identity switch's day under rule version 5 (P26 6.0, tdh-v1.5): a day
/// grouped by the chain's membership is one more `dayRoot`. Three of four
/// keys attest the tdh-v1.5 item, one (a node still on tdh-v1.4) attests
/// its own item, whose rule id and wallet root differ. The tdh-v1.5 root
/// passes, the minority's adds nothing to it and passes nothing, the
/// tdh-v1.5 item applies, and the tdh-v1.4 item is refused as not passed.
#[test]
fn a_tdh_v1_5_day_passes_and_applies_beside_a_minority_on_tdh_v1_4() {
    let (l, p, mut s) = (list(), params(), state());
    let t = u64::from(DAY) * DAY_MS + 1_800_000;
    let cx = AttestCx { params: &p, time_ms: t, bls: &KeysBls, rosters: &l };
    // tdhRuleId of tdh-v1.4 (chain 2's) and of tdh-v1.5 (P26 10, the same
    // registry): 0xe8b260b3...5de5.
    let v14 = ::keys::provisional::TDH_RULE_ID_2;
    let v15: B32 = [
        0xe8, 0xb2, 0x60, 0xb3, 0xed, 0x1f, 0xd2, 0x94, 0xec, 0xc4, 0x0c, 0x35, 0xec, 0xa1, 0x10, 0xa5, 0x8a, 0xea,
        0x19, 0xa6, 0x0d, 0xf8, 0x96, 0xa7, 0xa0, 0x85, 0x1c, 0x6b, 0x95, 0x80, 0x5d, 0xe5,
    ];
    let by_chain = TdhDailyApply { tdh_rule_id: v15, wallet_root: [5; 32], identity_count: 9, ..item() };
    let frozen = TdhDailyApply { tdh_rule_id: v14, wallet_root: [6; 32], identity_count: 11, ..item() };
    assert_ne!(attest::day_root(&by_chain), attest::day_root(&frozen));
    let majority = signed(&l, &by_chain, &[0, 2, 3]);
    let minority = signed(&l, &frozen, &[1]);
    let ran = attest::apply_attests(&mut s, &[minority, majority], &cx).unwrap().unwrap();
    assert_eq!((ran.items[0].counted, ran.items[0].passed), (25, false));
    assert_eq!((ran.items[1].counted, ran.items[1].passed), (75, true));
    assert!(attest::passed(&s, DAY, DAY, &attest::day_root(&by_chain)).unwrap());
    assert!(!attest::passed(&s, DAY, DAY, &attest::day_root(&frozen)).unwrap());
    let refused = daily::apply(&mut s.fork(), &frozen.system_item(), &ApplyContext { params: &p, time_ms: t });
    assert!(refused.is_err(), "the minority's item has not passed");
    daily::apply(&mut s, &by_chain.system_item(), &ApplyContext { params: &p, time_ms: t }).unwrap();
    let applied = typed::get::<typed::TdhDay, _>(&s, &keys::tdh_day(DAY)).unwrap();
    assert_eq!(applied.wallet_root, [5; 32]);
}
