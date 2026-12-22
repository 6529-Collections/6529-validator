//! TDH_ATTEST and the gated apply (rule version 5, design 2.3): each check
//! and its code, the bar's edges, rounds, ABSTAIN, late credit, the
//! history pair, the first day, a backlog, and the clean-up.

use super::*;
use crate::consensus::RosterEntry;
use crate::daily::{self, ApplyContext, SystemItem};
use crate::error::Fail;
use crate::typed::{TdhDay, TdhHistory};
use chain_state::state::StateScan;
use chain_state::State;

const NID: B32 = [7; 32];
/// The activation day, the chain's first TDH day.
const A: u32 = 20_000;
const HOUR: u64 = 3_600_000;

/// Rule version 5's values on `r`: its entry sets tdhAgreeMode 1 and
/// tdhApplyFromMs 0; the other keys' values are `Rules::v1`'s defaults, the
/// entry's (7, 2, 4,096, 3/4).
fn v5(r: Rules) -> Rules {
    Rules { version: TDH_AGREE_RULE_VERSION, tdh_agree_mode: 1, tdh_apply_from_ms: 0, ..r }
}

fn params() -> Params {
    Params { activation_day: A, ..Params::new(v5(Rules::v1(NID))) }
}

/// A roster list: keys `[i + 1; 32]`, pubkeys `[i; 48]`.
struct Ros(Vec<RosterEntry>);

impl RosterLists for Ros {
    fn len(&self, _: u32) -> Result<u32, ExecError> {
        Ok(self.0.len() as u32)
    }
    fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
        self.0.get(i as usize).copied().ok_or(ExecError::Invariant("past the list"))
    }
}

fn entry(i: u8, weight: u64, active: bool) -> RosterEntry {
    RosterEntry { key_id: [i + 1; 32], pubkey: [i; 48], account: [100 + i; 32], weight, first: false, active }
}

/// Ten active keys of weight 10: W = X = 100, F = 0, so the bar is 67.
fn ten() -> Ros {
    Ros((0..10).map(|i| entry(i, 10, true)).collect())
}

/// A stand-in BLS that verifies only the exact key set, in roster order,
/// each counted once: the signature's first 32 bytes are keccak256 of the
/// digest and the keys.
struct KeySet;

fn sign(digest: &B32, keys: &[&[u8; 48]]) -> [u8; 96] {
    let mut v = digest.to_vec();
    for k in keys {
        v.extend_from_slice(&k[..]);
    }
    let mut out = [0u8; 96];
    out[..32].copy_from_slice(&keccak256(&v));
    out
}

impl Bls for KeySet {
    fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
        true
    }
    fn decodes_signature(&self, _: &[u8; 96]) -> bool {
        true
    }
    fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
        false
    }
    fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
        if keys.is_empty() || keys.iter().any(|k| k.1 != 1) {
            return Counted::Fails;
        }
        let ks: Vec<&[u8; 48]> = keys.iter().map(|k| k.0).collect();
        match *sig == sign(digest, &ks) {
            true => Counted::Verifies,
            false => Counted::Fails,
        }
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

/// A day's item; `salt` gives another root for the same day.
fn day_item(day: u32, salt: u8) -> TdhDailyApply {
    TdhDailyApply {
        cycle_day: day,
        boundary: u64::from(day) * 86_400,
        tdh_rule_id: [1; 32],
        cutoff_number: 7,
        cutoff_hash: [2; 32],
        wallet_root: [salt; 32],
        wallet_count: 4,
        total_tdh: 100,
        ..TdhDailyApply::default()
    }
}

fn root(day: u32, salt: u8) -> B32 {
    day_root(&day_item(day, salt))
}

/// An attestation by roster indices `idx`, signed.
#[allow(clippy::too_many_arguments)]
fn att_full(ros: &Ros, day: u32, round: u32, r: B32, hist: B32, hc: u64, class: u8, idx: &[u32]) -> TdhAttest {
    let n = ros.0.len() as u32;
    let mut a = TdhAttest {
        day,
        round,
        day_root: r,
        history_root: hist,
        history_count: hc,
        source_class: class,
        signers: signers(n, idx).unwrap(),
        aggregate: [0; 96],
    };
    let mut sorted = idx.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let keys: Vec<&[u8; 48]> = sorted.iter().map(|&i| &ros.0[i as usize].pubkey).collect();
    a.aggregate = sign(&a.digest(&NID), &keys);
    a
}

/// A root attestation with history (H, 9) and class 1.
fn att(ros: &Ros, day: u32, round: u32, r: B32, idx: &[u32]) -> TdhAttest {
    att_full(ros, day, round, r, [0x4B; 32], 9, CLASS_OWN_NODE, idx)
}

fn abstain(ros: &Ros, day: u32, round: u32, idx: &[u32]) -> TdhAttest {
    att_full(ros, day, round, ZERO32, ZERO32, 0, CLASS_OWN_NODE, idx)
}

struct World {
    s: State,
    ros: Ros,
    p: Params,
}

/// `current` applied, and Roster records W = X = 100, F = 0 for `rounds`.
fn world(current: u32, rounds: &[u32]) -> World {
    let mut s = State::new();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: current }).unwrap();
    for &r in rounds {
        let rec = Roster { roster_root: [0xAA; 32], keys: 10, accounts: 10, w: 100, x: 100, ..Roster::default() };
        typed::put(&mut s, &keys::roster(r), &rec).unwrap();
    }
    World { s, ros: ten(), p: params() }
}

fn at(round: u32) -> u64 {
    u64::from(round) * DAY_MS + HOUR
}

impl World {
    fn run_at(&mut self, time_ms: u64, items: &[TdhAttest]) -> Result<Result<AttestRan, Refused>, ExecError> {
        let cx = AttestCx { params: &self.p, time_ms, bls: &KeySet, rosters: &self.ros };
        apply_attests(&mut self.s, items, &cx)
    }

    fn run(&mut self, round: u32, items: &[TdhAttest]) -> Result<Result<AttestRan, Refused>, ExecError> {
        self.run_at(at(round), items)
    }

    /// Runs and expects success.
    fn ok(&mut self, round: u32, items: &[TdhAttest]) -> AttestRan {
        self.run(round, items).unwrap().unwrap()
    }

    /// Runs and expects the refusal `code` at item `item`, nothing
    /// written.
    fn refused(&mut self, round: u32, items: &[TdhAttest], item: u16, code: u16) {
        let before = self.s.roots();
        let got = self.run(round, items).unwrap();
        assert_eq!(got, Err(Refused { item, reject: Reject::new(code) }));
        assert_eq!(self.s.roots(), before, "a refusal writes nothing");
    }

    fn apply(&mut self, item: &TdhDailyApply, time_ms: u64) -> Result<daily::Applied, Fail> {
        daily::apply(&mut self.s, &item.system_item(), &ApplyContext { params: &self.p, time_ms })
    }

    fn current(&self) -> u32 {
        typed::get::<Meta, _>(&self.s, &keys::meta()).unwrap().tdh_cycle_current
    }

    fn key(&self, day: u32, round: u32, i: u8) -> Option<TdhKeyRoot> {
        key_root(&self.s, day, round, &[i + 1; 32]).unwrap()
    }

    /// Every record of the attestation families.
    fn attest_records(&self) -> usize {
        use chain_state::keys::family as f;
        [f::TDH_TALLY, f::TDH_HIST_TALLY, f::TDH_KEY_ROOT, f::TDH_PASSED, f::TDH_ROUND, f::TDH_KEY_AT, f::TDH_CLEAN]
            .iter()
            .map(|fam| self.s.range(&fam.to_be_bytes(), None, usize::MAX).unwrap().len())
            .sum()
    }
}

// ------------------------------------------------------------- the item

#[test]
fn the_item_round_trips_and_kind_2_waits_for_rule_version_5() {
    let ros = ten();
    let a = att(&ros, A, A, root(A, 1), &[0, 3, 9]);
    let bytes = a.system_item();
    assert_eq!(bytes.len(), 2 + TdhAttest::FIXED_LEN + 2);
    let v5 = params().rules;
    assert_eq!(SystemItem::decode(&bytes, &v5), Ok(SystemItem::Attest(a.clone())));
    assert_eq!(SystemItem::decode(&bytes, &v5).unwrap().encode(), bytes);
    // Before rule version 5 every byte decodes as TdhDailyApply::decode_item
    // does: kind 2 is SYSTEM_TX_MISMATCH, kind 1 the apply.
    for v in 1..TDH_AGREE_RULE_VERSION {
        let r = Rules { version: v, ..Rules::v1(NID) };
        assert_eq!(SystemItem::decode(&bytes, &r), Err(Reject::new(codes::SYSTEM_TX_MISMATCH)), "{v}");
        let apply = day_item(A, 1).system_item();
        assert_eq!(SystemItem::decode(&apply, &r), Ok(SystemItem::Apply(day_item(A, 1))));
        for cut in [&apply[..1], &apply[..apply.len() - 1]] {
            assert_eq!(SystemItem::decode(cut, &r), TdhDailyApply::decode_item(cut).map(SystemItem::Apply));
        }
    }
    assert_eq!(SystemItem::decode(&day_item(A, 1).system_item(), &v5), Ok(SystemItem::Apply(day_item(A, 1))));
    // Kind 3 (READY) and up are unknown at rule version 5.
    let mut ready = bytes.clone();
    ready[1] = 3;
    assert_eq!(SystemItem::decode(&ready, &v5), Err(Reject::new(codes::SYSTEM_TX_MISMATCH)));
    // A body cut short, a byte past its end, a bitlist over 4,000 bytes.
    assert_eq!(SystemItem::decode(&bytes[..bytes.len() - 1], &v5), Err(Reject::new(codes::MALFORMED)));
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(SystemItem::decode(&long, &v5), Err(Reject::new(codes::TRAILING_BYTES)));
    let mut big = a.clone();
    big.signers = vec![0; 4_001];
    assert_eq!(SystemItem::decode(&big.system_item(), &v5), Err(Reject::new(codes::FIELD_BOUND)));
    big.signers = vec![0; 4_000];
    assert!(SystemItem::decode(&big.system_item(), &v5).is_ok());
}

#[test]
fn the_digests() {
    // dayRoot hashes CE of the whole item; agreeRoot binds the pair;
    // ABSTAIN's agreeRoot is 0; the digest binds every field and the network.
    let h = day_item(A, 1);
    let want = Abi::tagged("6529.TdhDay.v1").bytes32(&keccak256(&h.encode())).hash();
    assert_eq!(day_root(&h), want);
    assert_ne!(day_root(&h), day_root(&TdhDailyApply { actors_count: 1, ..h }), "the 18th field counts");
    let r = day_root(&h);
    let ag = agree_root(&r, &[3; 32], 9);
    assert_eq!(ag, Abi::tagged("6529.TdhAgree.v1").bytes32(&r).bytes32(&[3; 32]).uint(9).hash());
    assert_ne!(ag, agree_root(&r, &[3; 32], 10));
    assert_eq!(agree_root(&ZERO32, &ZERO32, 0), ZERO32);
    let d = attest_digest(&NID, A, A + 1, &ag, 2);
    let want =
        Abi::tagged("6529.TdhAttest.v1").bytes32(&NID).uint(A.into()).uint((A + 1).into()).bytes32(&ag).uint(2).hash();
    assert_eq!(d, want);
    for other in [
        attest_digest(&[8; 32], A, A + 1, &ag, 2),
        attest_digest(&NID, A + 1, A + 1, &ag, 2),
        attest_digest(&NID, A, A + 2, &ag, 2),
        attest_digest(&NID, A, A + 1, &r, 2),
        attest_digest(&NID, A, A + 1, &ag, 1),
    ] {
        assert_ne!(d, other);
    }
}

// ------------------------------------------------------------ the checks

#[test]
fn the_form() {
    let mut w = world(A, &[A]);
    let r = root(A, 1);
    for class in [0u8, 3, 255] {
        let a = att_full(&w.ros, A, A, r, [1; 32], 1, class, &[0]);
        w.refused(A, &[a], 0, codes::BAD_ENUM);
    }
    // ABSTAIN carries no history pair.
    for (h, c) in [([1; 32], 0), (ZERO32, 1)] {
        let a = att_full(&w.ros, A, A, ZERO32, h, c, CLASS_OWN_NODE, &[0]);
        w.refused(A, &[a], 0, codes::FIELD_RULE);
    }
    // Both classes pass, and a root may carry a history pair of zero.
    w.ok(A, &[att_full(&w.ros, A, A, r, ZERO32, 0, CLASS_VERIFIED, &[0])]);
    w.ok(A, &[att_full(&w.ros, A, A, r, [1; 32], 1, CLASS_OWN_NODE, &[1])]);
}

#[test]
fn at_most_two_items_a_block() {
    let mut w = world(A, &[A]);
    let r = root(A, 1);
    let three = [att(&w.ros, A, A, r, &[0]), att(&w.ros, A, A, r, &[1]), att(&w.ros, A, A, r, &[2])];
    w.refused(A, &three, 2, code::ITEMS);
    let ran = w.ok(A, &three[..2]);
    assert_eq!(ran.items.len(), 2);
    // No item: nothing read or written.
    assert_eq!(w.run(A, &[]).unwrap(), Ok(AttestRan::default()));
}

#[test]
fn the_round_is_the_blocks_day() {
    let mut w = world(A, &[A, A + 1]);
    let r = root(A + 1, 1);
    w.refused(A + 1, &[att(&w.ros, A + 1, A, r, &[0])], 0, code::ROUND);
    w.refused(A + 1, &[att(&w.ros, A + 1, A + 2, r, &[0])], 0, code::ROUND);
    w.ok(A + 1, &[att(&w.ros, A + 1, A + 1, r, &[0])]);
}

#[test]
fn the_window_with_a_day_applied() {
    // current N: the window is N .. N + 7, eight days; N is late credit.
    let n = A + 10;
    let round = n + 7;
    let mut w = world(n, &[round]);
    w.refused(round, &[att(&w.ros, n - 1, round, root(n - 1, 1), &[0])], 0, code::WINDOW);
    w.refused(round, &[att(&w.ros, n + 8, round, root(n + 8, 1), &[0])], 0, code::WINDOW);
    for d in n..=n + 7 {
        w.ok(round, &[att(&w.ros, d, round, root(d, 1), &[0])]);
    }
    assert_eq!(window_of(n, A, 7), Some((n, n + 7)));
}

#[test]
fn the_window_before_the_first_day() {
    // attestBeforeFirstDay: with no day applied the window starts at the
    // genesis day, A .. A + 6; A - 1 is refused.
    let mut w = world(0, &[A + 6]);
    let round = A + 6;
    w.refused(round, &[att(&w.ros, A - 1, round, root(A - 1, 1), &[0])], 0, code::WINDOW);
    w.refused(round, &[att(&w.ros, A + 7, round, root(A + 7, 1), &[0])], 0, code::WINDOW);
    for d in A..=A + 6 {
        w.ok(round, &[att(&w.ros, d, round, root(d, 1), &[0])]);
    }
    assert_eq!(window_of(0, A, 7), Some((A, A + 6)));
    assert_eq!(window_of(0, 0, 7), None, "no activation day names no day");
}

#[test]
fn a_day_not_yet_started() {
    // The day's 00:00 must be at or before the block: day A + 1 in a block
    // of day A, in the window, is refused; at A + 1's 00:00 sharp it
    // passes (a block of round A + 1).
    let mut w = world(0, &[A, A + 1]);
    w.refused(A, &[att(&w.ros, A + 1, A, root(A + 1, 1), &[0])], 0, code::DAY_NOT_STARTED);
    let a = att(&w.ros, A + 1, A + 1, root(A + 1, 1), &[0]);
    assert!(w.run_at(u64::from(A + 1) * DAY_MS, &[a]).unwrap().is_ok());
}

#[test]
fn the_signers() {
    let mut w = world(A, &[A]);
    let r = root(A, 1);
    // No Roster(round) record.
    let mut bare = world(A, &[]);
    bare.refused(A, &[att(&bare.ros, A, A, r, &[0])], 0, code::SIGNER);
    // A bitlist of the wrong length, or a bit past the roster.
    let mut a = att(&w.ros, A, A, r, &[0]);
    a.signers.push(0);
    w.refused(A, &[a.clone()], 0, code::SIGNER);
    a.signers = vec![1, 0b0000_0100];
    w.refused(A, &[a.clone()], 0, code::SIGNER);
    // No bit set.
    a.signers = vec![0, 0];
    w.refused(A, &[a], 0, code::NOTHING_NEW);
}

#[test]
fn the_signature() {
    let mut w = world(A, &[A]);
    let r = root(A, 1);
    let good = att(&w.ros, A, A, r, &[0, 1]);
    // Another key set, another day, another round's digest, a broken one.
    let mut other = good.clone();
    other.signers = signers(10, &[0, 2]).unwrap();
    w.refused(A, &[other], 0, code::SIGNATURE);
    let mut wrong = good.clone();
    wrong.history_count += 1;
    w.refused(A, &[wrong], 0, code::SIGNATURE);
    let mut bad = good.clone();
    bad.aggregate[0] ^= 1;
    w.refused(A, &[bad], 0, code::SIGNATURE);
    w.ok(A, &[good]);
}

#[test]
fn one_root_per_key_per_round() {
    // D7: a key's second root in a round is refused, the whole item with
    // it; the same keys may sign another root in the next round.
    let mut w = world(A, &[A + 1, A + 2]);
    let (r1, r2) = (root(A + 1, 1), root(A + 1, 2));
    w.ok(A + 1, &[att(&w.ros, A + 1, A + 1, r1, &[0, 1])]);
    w.refused(A + 1, &[att(&w.ros, A + 1, A + 1, r2, &[1, 2])], 0, code::ROOT_HELD);
    // A second item in the same block is checked against the first's writes.
    let both = [att(&w.ros, A + 1, A + 1, r2, &[3]), att(&w.ros, A + 1, A + 1, r1, &[3, 4])];
    w.refused(A + 1, &both, 1, code::ROOT_HELD);
    w.ok(A + 2, &[att(&w.ros, A + 1, A + 2, r2, &[0, 1])]);
    assert_eq!(w.key(A + 1, A + 1, 0).unwrap().day_root, r1);
    assert_eq!(w.key(A + 1, A + 2, 0).unwrap().day_root, r2);
}

#[test]
fn nothing_new_and_the_key_cap() {
    let mut w = world(A - 1, &[A]);
    let r = root(A, 1);
    w.ok(A, &[att(&w.ros, A, A, r, &[0, 1])]);
    // Same keys, same root: nothing new; another history pair or class of
    // the same root is ignored, not counted twice.
    w.refused(A, &[att(&w.ros, A, A, r, &[0, 1])], 0, code::NOTHING_NEW);
    let pair = att_full(&w.ros, A, A, r, [9; 32], 1, CLASS_VERIFIED, &[0, 1]);
    w.refused(A, &[pair], 0, code::NOTHING_NEW);
    // One new key among old ones: only it is recorded and counted.
    let ran = w.ok(A, &[att_full(&w.ros, A, A, r, [9; 32], 1, CLASS_VERIFIED, &[0, 1, 2])]);
    assert_eq!((ran.items[0].new_keys.clone(), ran.items[0].counted), (vec![[3; 32]], 10));
    assert_eq!(w.key(A, A, 0).unwrap().source_class, CLASS_OWN_NODE, "the first (root, class) stands");
    let t = tally(&w.s, A, A, &r).unwrap();
    assert_eq!((t.weight, t.weight_class1, t.weight_class2), (30, 20, 10));
    // The key cap: at tdhAttestKeysMax 2, three new keys are refused.
    let mut capped = world(A - 1, &[A]);
    let lo = AgreeRules { keys_max: 2, ..AgreeRules::of(&capped.p.rules) };
    let item = att(&capped.ros, A, A, r, &[0, 1, 2]);
    let before = capped.s.roots();
    let cx = AttestCx { params: &capped.p, time_ms: at(A), bls: &KeySet, rosters: &capped.ros };
    let mut o = Overlay::new(&capped.s);
    assert_eq!(one(&mut o, &item, &cx, &lo).unwrap(), Err(Reject::new(code::KEYS)));
    let two = att(&capped.ros, A, A, r, &[0, 1]);
    assert!(one(&mut o, &two, &cx, &lo).unwrap().is_ok());
    drop(o);
    assert_eq!(capped.s.roots(), before);
    // At the launch value, 4,096, a whole roster of 10 passes.
    capped.ok(A, &[att(&capped.ros, A, A, r, &(0..10).collect::<Vec<_>>())]);
}

#[test]
fn the_checks_run_in_order() {
    // An item breaking the round and the window gets the round's code; one
    // breaking the window and the signature, the window's; one breaking
    // the signature and holding another root, the signature's.
    let mut w = world(A - 1, &[A]);
    let r = root(A, 1);
    w.refused(A, &[att(&w.ros, A + 9, A + 1, r, &[0])], 0, code::ROUND);
    let mut x = att(&w.ros, A + 9, A, r, &[0]);
    x.aggregate = [0; 96];
    w.refused(A, &[x], 0, code::WINDOW);
    w.ok(A, &[att(&w.ros, A, A, r, &[0])]);
    let mut y = att(&w.ros, A, A, root(A, 2), &[0]);
    y.aggregate = [0; 96];
    w.refused(A, &[y], 0, code::SIGNATURE);
}

// ---------------------------------------------------------- the bar

#[test]
fn the_bar_at_its_edges() {
    let ar = AgreeRules::of(&params().rules);
    assert_eq!((ar.finality_num, ar.finality_den, ar.floor_num, ar.floor_den), (2, 3, 3, 4));
    let bar = |w: u64, x: u64, f: u64| Bar { weights: Weights { w, x, f }, rules: ar };
    // X binds: 3 w > 2 x 90, so 60 fails and 61 passes.
    assert!(!bar(100, 90, 0).passes(60) && bar(100, 90, 0).passes(61));
    // The floor binds: 3 w > 2 x 3/4 x 100 = 150, so 50 fails, 51 passes,
    // never below half of W - F however low X falls.
    for x in [0, 30, 75] {
        assert!(!bar(100, x, 0).passes(50) && bar(100, x, 0).passes(51), "{x}");
    }
    // F leaves the floor: W 120, F 20, X 40: 3/4 x 100 = 75 binds.
    assert!(!bar(120, 40, 20).passes(50) && bar(120, 40, 20).passes(51));
    // Ten keys of 10: 67 passes, 66 fails.
    assert!(!bar(100, 100, 0).passes(66) && bar(100, 100, 0).passes(67));
    // `needed` is the least passing weight, wherever the bar falls.
    for (w, x, f) in [(100, 100, 0), (100, 90, 0), (100, 30, 0), (120, 40, 20), (13_796, 9_001, 7), (1, 1, 0)] {
        let b = bar(w, x, f);
        let n = b.needed().unwrap();
        assert!(b.passes(n) && !b.passes(n - 1), "{w} {x} {f}: {n}");
    }
    assert_eq!(bar(100, 100, 0).needed(), Some(67));
    // An empty roster passes no weight of 0; the share is None.
    assert!(!bar(0, 0, 0).passes(0));
    assert_eq!(bar(0, 0, 0).share_bps(5), None);
    assert_eq!(bar(100, 90, 0).share_bps(60), Some(10_000));
    assert_eq!(bar(100, 90, 0).share_bps(30), Some(5_000));
    // Before rule version 5 nothing attests and nothing is gated.
    for v in 1..TDH_AGREE_RULE_VERSION {
        let old = AgreeRules::of(&Rules { version: v, tdh_agree_mode: 1, ..Rules::v1(NID) });
        assert!(!old.attests && !old.gated() && old.pending_days == 0 && old.items_max == 0, "{v}");
    }
}

#[test]
fn the_tally_passes_at_the_bar_and_counts_active_weight_only() {
    // Six active keys (60) fail; the seventh's 10 passes (70 > 66.7). A
    // first-day or inactive key records but adds nothing.
    let mut w = world(A, &[A + 1]);
    w.ros.0[9].active = false;
    let r = root(A + 1, 1);
    let ran = w.ok(A + 1, &[att(&w.ros, A + 1, A + 1, r, &[0, 1, 2, 3, 4, 5, 9])]);
    assert_eq!((ran.items[0].counted, ran.items[0].passed), (60, false));
    assert_eq!(passing(&w.s, A + 1, A + 1).unwrap(), None);
    assert!(w.key(A + 1, A + 1, 9).is_some(), "the inactive key is recorded");
    let ran = w.ok(A + 1, &[att(&w.ros, A + 1, A + 1, r, &[6])]);
    assert!(ran.items[0].passed);
    let p = passing(&w.s, A + 1, A + 1).unwrap().unwrap();
    assert_eq!((p.day_root, p.history_root, p.history_count), (r, [0x4B; 32], 9));
    // Later keys of the root, of its pair or another, change no pass: the
    // first record stands, its history pair with it.
    let later = [att(&w.ros, A + 1, A + 1, r, &[7]), att_full(&w.ros, A + 1, A + 1, r, [9; 32], 1, 2, &[8])];
    let ran = w.ok(A + 1, &later);
    assert!(ran.items.iter().all(|i| !i.passed && !i.history_passed));
    assert_eq!(passing(&w.s, A + 1, A + 1).unwrap(), Some(p));
    assert!(passed(&w.s, A + 1, A + 1, &r).unwrap());
    assert!(!passed(&w.s, A + 1, A + 1, &root(A + 1, 2)).unwrap());
    assert!(!passed(&w.s, A + 1, A + 2, &r).unwrap(), "another round");
    let b = bar(&w.s, A + 1, &w.p.rules).unwrap().unwrap();
    assert_eq!(b.share_bps(tally(&w.s, A + 1, A + 1, &r).unwrap().weight), Some(13_500));
    assert_eq!(share_bps(&w.s, A + 1, A + 1, &r, &w.p.rules).unwrap(), Some(13_500));
    assert_eq!(share_bps(&w.s, A + 1, A + 1, &root(A + 1, 2), &w.p.rules).unwrap(), Some(0));
    assert_eq!(share_bps(&w.s, A + 1, A + 3, &r, &w.p.rules).unwrap(), None, "no Roster(A + 3)");
}

#[test]
fn two_roots_cannot_pass_in_one_round() {
    // Seven keys pass R1; the other three, all the rest, sign R2 and stay
    // far below; the record keeps R1.
    let mut w = world(A, &[A + 1]);
    let (r1, r2) = (root(A + 1, 1), root(A + 1, 2));
    w.ok(A + 1, &[att(&w.ros, A + 1, A + 1, r1, &[0, 1, 2, 3, 4, 5, 6])]);
    let ran = w.ok(A + 1, &[att(&w.ros, A + 1, A + 1, r2, &[7, 8, 9])]);
    assert!(!ran.items[0].passed);
    assert_eq!(passing(&w.s, A + 1, A + 1).unwrap().unwrap().day_root, r1);
    assert_eq!(tally(&w.s, A + 1, A + 1, &r2).unwrap().weight, 30);
}

// ------------------------------------------------------------- ABSTAIN

#[test]
fn abstain_then_a_root() {
    // ABSTAIN adds nothing; a root overwrites it once and counts once.
    let mut w = world(A, &[A + 1]);
    let r = root(A + 1, 1);
    let ran = w.ok(A + 1, &[abstain(&w.ros, A + 1, A + 1, &[0, 1, 2])]);
    assert_eq!((ran.items[0].new_keys.len(), ran.items[0].counted), (3, 0));
    assert_eq!(w.key(A + 1, A + 1, 0).unwrap(), TdhKeyRoot { source_class: 1, ..TdhKeyRoot::default() });
    // ABSTAIN again on the same keys: nothing new.
    w.refused(A + 1, &[abstain(&w.ros, A + 1, A + 1, &[0, 1])], 0, code::NOTHING_NEW);
    let ran = w.ok(A + 1, &[att(&w.ros, A + 1, A + 1, r, &[0, 1, 2, 3])]);
    assert_eq!((ran.items[0].new_keys.len(), ran.items[0].counted), (4, 40));
    assert_eq!(w.key(A + 1, A + 1, 0).unwrap().day_root, r);
    // The overwrite kept one index entry per key.
    assert_eq!(typed::get::<TdhRound, _>(&w.s, &keys::tdh_round(A + 1, A + 1)).unwrap().keys, 4);
    // Counted once: the root again on those keys is nothing new.
    w.refused(A + 1, &[att(&w.ros, A + 1, A + 1, r, &[0, 1])], 0, code::NOTHING_NEW);
    assert_eq!(tally(&w.s, A + 1, A + 1, &r).unwrap().weight, 40);
}

#[test]
fn a_root_then_abstain() {
    // An ABSTAIN item passes over keys holding a root: not invalid for
    // them, and they keep their root; it needs one key new to the round.
    let mut w = world(A, &[A + 1]);
    let r = root(A + 1, 1);
    w.ok(A + 1, &[att(&w.ros, A + 1, A + 1, r, &[0, 1])]);
    w.refused(A + 1, &[abstain(&w.ros, A + 1, A + 1, &[0, 1])], 0, code::NOTHING_NEW);
    let ran = w.ok(A + 1, &[abstain(&w.ros, A + 1, A + 1, &[0, 1, 2])]);
    assert_eq!(ran.items[0].new_keys, vec![[3; 32]]);
    assert_eq!(w.key(A + 1, A + 1, 0).unwrap().day_root, r);
    assert_eq!(w.key(A + 1, A + 1, 2).unwrap().day_root, ZERO32);
    assert_eq!(tally(&w.s, A + 1, A + 1, &r).unwrap().weight, 20);
}

// ------------------------------------------------- rounds and the apply

#[test]
fn the_apply_needs_its_root_passed_in_the_blocks_round() {
    let n = A + 1;
    let mut w = world(A, &[n, n + 1]);
    let (h, r) = (day_item(n, 1), root(n, 1));
    let t = at(n);
    let not_passed = Err(Fail::Rule(Reject::new(code::APPLY_NOT_PASSED)));
    // No attestation: a refusal, never an execution error.
    assert_eq!(w.apply(&h, t), not_passed);
    // Another root passed.
    let other = day_item(n, 2);
    w.ok(n, &[att(&w.ros, n, n, root(n, 2), &[0, 1, 2, 3, 4, 5, 6])]);
    assert_eq!(w.apply(&h, t), not_passed);
    // It passed in round n; in a block of round n + 1 that record is
    // another round's, and nothing has passed there.
    assert_eq!(w.apply(&other, at(n + 1)), not_passed);
    // In round n it applies, with 5.3's effects and TdhHistory.
    let before = w.s.copy_full();
    w.apply(&other, t).unwrap();
    assert_eq!(w.current(), n);
    assert_eq!(typed::get::<TdhDay, _>(&w.s, &keys::tdh_day(n)).unwrap(), other.record());
    let hist = typed::get::<TdhHistory, _>(&w.s, &keys::tdh_history(n)).unwrap();
    assert_eq!(hist, TdhHistory { history_root: [0x4B; 32], history_count: 9 });
    // The refusal codes before the pass keep 0x0412: a skipped day.
    let mut s2 = before;
    let skip = day_item(n + 1, 1);
    let got = daily::apply(&mut s2, &skip.system_item(), &ApplyContext { params: &w.p, time_ms: at(n + 1) });
    assert_eq!(got, Err(Fail::Rule(Reject::new(codes::TDH_APPLY_INVALID))));
    let _ = r;
}

#[test]
fn mode_0_keeps_the_equality_path() {
    // Rule versions 1 to 4: the apply needs no attestation, writes no
    // TdhHistory, and the state is the one today's code writes.
    let n = A + 1;
    for v in 1..TDH_AGREE_RULE_VERSION {
        let p = Params { activation_day: A, ..Params::new(Rules { version: v, ..Rules::v1(NID) }) };
        let mut s = State::new();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: A }).unwrap();
        let mut today = s.copy_full();
        let h = day_item(n, 1);
        let cx = ApplyContext { params: &p, time_ms: u64::from(n) * DAY_MS + 7_200_000 };
        daily::apply(&mut s, &h.system_item(), &cx).unwrap();
        // Today's effects, written by hand.
        typed::put(&mut today, &keys::tdh_day(n), &h.record()).unwrap();
        typed::put(&mut today, &keys::meta(), &Meta { tdh_cycle_current: n }).unwrap();
        assert_eq!(s.roots(), today.roots(), "{v}");
        assert!(!records::exists(&s, &keys::tdh_history(n)).unwrap());
    }
}

#[test]
fn a_rollback_to_mode_0_restores_the_equality_path() {
    // 5.4: a later raise setting tdhAgreeMode 0 at rule version 5 or after.
    // The apply needs no pass again and writes no TdhHistory; attestations
    // still decode and count, gating nothing.
    let n = A + 1;
    let mut w = world(A, &[n]);
    w.p.rules.tdh_agree_mode = 0;
    let ar = AgreeRules::of(&w.p.rules);
    assert!(ar.attests && !ar.gated());
    w.ok(n, &[att(&w.ros, n, n, root(n, 1), &(0..10).collect::<Vec<_>>())]);
    w.apply(&day_item(n, 2), at(n)).unwrap();
    assert_eq!(typed::get::<TdhDay, _>(&w.s, &keys::tdh_day(n)).unwrap(), day_item(n, 2).record());
    assert!(!records::exists(&w.s, &keys::tdh_history(n)).unwrap());
}

#[test]
fn the_b1_split_clears_in_a_later_round() {
    // The stress test's B1 (design 2.3): on day N, 60% sign R1 and 40% R2;
    // neither passes. In round N + 1 the 40% still hold R2 for (N, N + 1)
    // and can't sign R1 there. In round N + 2 everyone signs R1, it passes,
    // and day N applies in a block of day N + 2; N + 1 follows.
    let n = A + 3;
    let mut w = world(n - 1, &[n, n + 1, n + 2]);
    let (r1, r2) = (root(n, 1), root(n, 2));
    let (most, rest): (Vec<u32>, Vec<u32>) = ((0..6).collect(), (6..10).collect());
    w.ok(n, &[att(&w.ros, n, n, r1, &most), att(&w.ros, n, n, r2, &rest)]);
    assert_eq!(passing(&w.s, n, n).unwrap(), None);
    assert!(w.apply(&day_item(n, 1), at(n)).is_err());
    // Round N + 1: the 40% sign R2 again before their fix, then can't
    // switch; the 60% alone stay below the bar.
    w.ok(n + 1, &[att(&w.ros, n, n + 1, r1, &most), att(&w.ros, n, n + 1, r2, &rest)]);
    w.refused(n + 1, &[att(&w.ros, n, n + 1, r1, &rest)], 0, code::ROOT_HELD);
    assert_eq!(passing(&w.s, n, n + 1).unwrap(), None);
    // Round N + 2: all sign R1 for N, and N + 1's root too.
    let all: Vec<u32> = (0..10).collect();
    let ran = w.ok(n + 2, &[att(&w.ros, n, n + 2, r1, &all), att(&w.ros, n + 1, n + 2, root(n + 1, 1), &all)]);
    assert!(ran.items[0].passed && ran.items[1].passed);
    w.apply(&day_item(n, 1), at(n + 2)).unwrap();
    w.apply(&day_item(n + 1, 1), at(n + 2) + 60_000).unwrap();
    assert_eq!(w.current(), n + 1);
}

#[test]
fn a_backlog_applies_in_order_a_block_apart() {
    // Days N .. N + 3 pending; every tally runs in the same round, each day
    // passes, and they apply one a block, in order. A later day can't jump
    // ahead.
    let n = A + 1;
    let round = n + 5;
    let mut w = world(A, &[round]);
    let all: Vec<u32> = (0..10).collect();
    for d in n..n + 4 {
        w.ok(round, &[att(&w.ros, d, round, root(d, 1), &all)]);
    }
    assert_eq!(w.apply(&day_item(n + 1, 1), at(round)), Err(Fail::Rule(Reject::new(codes::TDH_APPLY_INVALID))));
    for (i, d) in (n..n + 4).enumerate() {
        w.apply(&day_item(d, 1), at(round) + 30_000 * i as u64).unwrap();
        assert_eq!(w.current(), d);
    }
}

#[test]
fn the_first_day_applies_by_attestation() {
    // attestBeforeFirstDay: no day applied; the genesis day A is the next,
    // signed at once; it applies in round A once it passes.
    let mut w = world(0, &[A]);
    let all: Vec<u32> = (0..10).collect();
    w.ok(A, &[att(&w.ros, A, A, root(A, 1), &all)]);
    w.apply(&day_item(A, 1), at(A)).unwrap();
    assert_eq!(w.current(), A);
    // A is now the late-credit day; A - 1 never was in the window.
    w.refused(A, &[att(&w.ros, A - 1, A, root(A - 1, 1), &[0])], 0, code::WINDOW);
}

#[test]
fn the_history_pair_split() {
    // Seven keys sign the root, four with one history pair and three with
    // another: the day passes and applies, no pair passes, TdhHistory is
    // absent. Where one pair has the bar, it is written, and it goes with
    // TdhDay[N - 2].
    let n = A + 1;
    let mut w = world(A, &[n]);
    let r = root(n, 1);
    let p1 = att_full(&w.ros, n, n, r, [1; 32], 5, CLASS_OWN_NODE, &[0, 1, 2, 3]);
    let p2 = att_full(&w.ros, n, n, r, [2; 32], 5, CLASS_VERIFIED, &[4, 5, 6]);
    let ran = w.ok(n, &[p1, p2]);
    assert!(ran.items[1].passed && !ran.items[0].history_passed && !ran.items[1].history_passed);
    w.apply(&day_item(n, 1), at(n)).unwrap();
    assert!(!records::exists(&w.s, &keys::tdh_history(n)).unwrap(), "no pair passed");

    let mut w = world(A, &[n, n + 1, n + 2]);
    let all: Vec<u32> = (0..10).collect();
    let ran = w.ok(n, &[att(&w.ros, n, n, r, &all)]);
    assert!(ran.items[0].passed && ran.items[0].history_passed);
    w.apply(&day_item(n, 1), at(n)).unwrap();
    assert!(records::exists(&w.s, &keys::tdh_history(n)).unwrap());
    // N + 1 and N + 2 apply; with the binding step past N, TdhDay[N] and
    // TdhHistory[N] go together.
    let scan = crate::typed::BindingScan { finished_day: n, ..Default::default() };
    typed::put(&mut w.s, &keys::binding_scan(), &scan).unwrap();
    for d in [n + 1, n + 2] {
        w.ok(d, &[att(&w.ros, d, d, root(d, 1), &all)]);
        w.apply(&day_item(d, 1), at(d)).unwrap();
    }
    assert!(!records::exists(&w.s, &keys::tdh_day(n)).unwrap());
    assert!(!records::exists(&w.s, &keys::tdh_history(n)).unwrap());
    assert!(records::exists(&w.s, &keys::tdh_history(n + 1)).unwrap());
}

#[test]
fn a_pair_passes_later_in_the_round() {
    // The root passes with the pair below the bar; later attesters of the
    // same pair lift it past, in the same round, and the apply then writes
    // TdhHistory.
    let n = A + 1;
    let mut w = world(A, &[n]);
    let r = root(n, 1);
    let p1 = |idx: &[u32]| att_full(&ten(), n, n, r, [1; 32], 5, CLASS_OWN_NODE, idx);
    let p2 = att_full(&w.ros, n, n, r, [2; 32], 5, CLASS_OWN_NODE, &[0, 1, 2]);
    w.ok(n, &[p2, p1(&[3, 4, 5, 6])]);
    assert_eq!(passing(&w.s, n, n).unwrap().unwrap().history_root, ZERO32);
    let ran = w.ok(n, &[p1(&[7, 8, 9])]);
    assert!(ran.items[0].history_passed);
    let p = passing(&w.s, n, n).unwrap().unwrap();
    assert_eq!((p.history_root, p.history_count), ([1; 32], 5));
}

#[test]
fn late_credit_until_the_next_day_applies() {
    // Day N applied (current N): an attestation for N still goes in,
    // recorded and credited, counted in no tally. A root other than the
    // applied one is accepted too. Once N + 1 applies, N is refused.
    let n = A + 2;
    let mut w = world(n, &[n, n + 1]);
    let ran = w.ok(n, &[att(&w.ros, n, n, root(n, 1), &[0, 1]), att(&w.ros, n, n, root(n, 9), &[2])]);
    assert_eq!((ran.items[0].new_keys.len(), ran.items[0].counted, ran.items[0].passed), (2, 0, false));
    assert_eq!(ran.items[1].new_keys.len(), 1);
    assert_eq!(tally(&w.s, n, n, &root(n, 1)).unwrap(), TdhTally::default());
    let all: Vec<u32> = (0..10).collect();
    w.ok(n + 1, &[att(&w.ros, n + 1, n + 1, root(n + 1, 1), &all)]);
    w.ok(n + 1, &[att(&w.ros, n, n + 1, root(n, 1), &[3])]);
    w.apply(&day_item(n + 1, 1), at(n + 1)).unwrap();
    w.refused(n + 1, &[att(&w.ros, n, n + 1, root(n, 1), &[4])], 0, code::WINDOW);
}

#[test]
fn a_full_clean_list_refuses_a_new_pair_only() {
    // TdhClean holds 64 pairs at most; it never fills while the clean-up
    // keeps up, and if it did, an item opening a 65th pair is refused (a
    // repairable refusal, not an execution error). A pair already open
    // still takes keys.
    let mut w = world(A, &[A + 1]);
    w.ok(A + 1, &[att(&w.ros, A + 1, A + 1, root(A + 1, 1), &[0])]);
    let mut cl = typed::get::<TdhClean, _>(&w.s, &keys::tdh_clean()).unwrap();
    cl.pairs.extend((0..63).map(|i| pair(A - 100 + i, A - 50)));
    typed::put(&mut w.s, &keys::tdh_clean(), &cl).unwrap();
    w.refused(A + 1, &[att(&w.ros, A + 2, A + 1, root(A + 2, 1), &[0])], 0, code::DAY_NOT_STARTED);
    w.refused(A + 1, &[att(&w.ros, A, A + 1, root(A, 1), &[0])], 0, code::WINDOW);
    w.ok(A + 1, &[att(&w.ros, A + 1, A + 1, root(A + 1, 1), &[1])]);
}

#[test]
fn a_refused_second_item_writes_nothing() {
    let mut w = world(A, &[A]);
    let good = att(&w.ros, A, A, root(A, 1), &[0, 1]);
    let mut bad = att(&w.ros, A, A, root(A, 1), &[2]);
    bad.aggregate = [0; 96];
    w.refused(A, &[good, bad], 1, code::SIGNATURE);
    assert_eq!(w.attest_records(), 0);
}

// -------------------------------------------------------------- clean-up

#[test]
fn the_clean_up_deletes_dead_pairs_only_and_within_its_budget() {
    let n = A + 1;
    let mut w = world(A, &[n, n + 1]);
    let all: Vec<u32> = (0..10).collect();
    // Round n: n passes, and two keys give A, applied, its late credit;
    // round n + 1: n + 1 has three keys of a root and an ABSTAIN.
    w.ok(n, &[att(&w.ros, n, n, root(n, 1), &all), att(&w.ros, A, n, root(A, 1), &[0, 1])]);
    w.ok(n + 1, &[att(&w.ros, n + 1, n + 1, root(n + 1, 1), &[0, 1, 2]), abstain(&w.ros, n + 1, n + 1, &[3])]);
    let cl = |w: &World| typed::get::<TdhClean, _>(&w.s, &keys::tdh_clean()).unwrap().pairs;
    assert_eq!(cl(&w), vec![pair(n, n), pair(A, n), pair(n + 1, n + 1)]);
    let rules = w.p.rules.clone();
    // In round n nothing is dead: no write.
    let before = w.s.roots();
    assert_eq!(clean(&mut w.s, &rules, n, u64::MAX, 1_024).unwrap(), Cleaned::default());
    assert_eq!(w.s.roots(), before);
    // In round n + 1, (n, n) and (A, n) are dead. A budget of 0 still
    // runs one unit; the pair waits.
    let got = clean(&mut w.s, &rules, n + 1, 0, 1_024).unwrap();
    assert_eq!((got.keys, got.pairs.len()), (1, 0));
    assert_eq!(typed::get::<TdhRound, _>(&w.s, &keys::tdh_round(n, n)).unwrap().keys, 9);
    // At most `max_units` a block.
    let got = clean(&mut w.s, &rules, n + 1, u64::MAX, 4).unwrap();
    assert_eq!(got.keys, 4);
    let prices = AttestPrices::of(&rules);
    assert_eq!(got.work, 4 * prices.unit(2));
    // Then the rest of both dead pairs; the live one stays whole.
    let got = clean(&mut w.s, &rules, n + 1, u64::MAX, 1_024).unwrap();
    assert_eq!(got.pairs, vec![(n, n), (A, n)]);
    assert_eq!(cl(&w), vec![pair(n + 1, n + 1)]);
    assert!(!records::exists(&w.s, &keys::tdh_passed(n, n)).unwrap());
    assert!(!records::exists(&w.s, &keys::tdh_tally(n, n, &root(n, 1))).unwrap());
    assert!(w.key(n + 1, n + 1, 3).is_some());
    // Day n + 1 applying kills (n + 1, n + 1) though its round runs on.
    w.ok(n + 1, &[att(&w.ros, n + 1, n + 1, root(n + 1, 1), &[4, 5, 6, 7])]);
    w.apply(&day_item(n, 1), at(n + 1)).unwrap_err();
    // (Day n passed in round n, not n + 1: it can't apply in round n + 1;
    // set it applied directly to test the kill.)
    typed::put(&mut w.s, &keys::meta(), &Meta { tdh_cycle_current: n + 2 }).unwrap();
    let got = clean(&mut w.s, &rules, n + 1, u64::MAX, 1_024).unwrap();
    assert_eq!(got.pairs, vec![(n + 1, n + 1)]);
    assert_eq!(w.attest_records(), 0, "every attestation record is gone");
}

#[test]
fn system_work_runs_the_clean_up_from_rule_version_5_only() {
    use crate::consensus::Cx8;
    use crate::params::{Block, Env};
    use crate::tdh::HeldLists;
    // No day applied, so the binding step and the roster scan have nothing
    // to do.
    let n = A + 1;
    let mut w = world(0, &[n]);
    w.ok(n, &[att(&w.ros, n, n, root(n, 1), &[0, 1])]);
    let held = HeldLists::new();
    let run_in = |s: &mut State, p: &Params, day: u32| {
        let env = Env {
            block: Block { height: 9, time_ms: at(day) },
            params: p,
            tdh: &held,
            entry_ordinal: &crate::EntryOrdinal::new(),
        };
        let sched = p.lone_schedule();
        let slot = sched.slot_at_ms(env.block.time_ms).unwrap();
        crate::system::run(s, &env, &Cx8::bare(&sched, slot)).unwrap()
    };
    // Rule version 4 doesn't run it, even with records there.
    let v4 = Params { activation_day: A, ..Params::new(Rules { version: 4, ..Rules::v1(NID) }) };
    let mut s4 = w.s.copy_full();
    let r = run_in(&mut s4, &v4, n + 1);
    assert_eq!(r.tdh_clean, Cleaned::default());
    assert!(records::exists(&s4, &keys::tdh_clean()).unwrap());
    // Rule version 5 cleans the dead pair, its work in the run's total.
    let mut s5 = w.s.copy_full();
    let r = run_in(&mut s5, &w.p, n + 1);
    assert_eq!(r.tdh_clean.pairs, vec![(n, n)]);
    assert!(r.used() >= r.tdh_clean.work);
    assert!(!records::exists(&s5, &keys::tdh_clean()).unwrap());
}
