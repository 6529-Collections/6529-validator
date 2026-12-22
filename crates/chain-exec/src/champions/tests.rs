//! The champions' execution rules on a hand-made state: the Receivable's
//! mark and its writers, step 9's checks in order at their edges, the
//! daily cap at its equality and one past, the freeze rule and the daily
//! champion pass.

use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::StateView;
use chain_state::State;
use chain_tx::champions::{Freeze, UNFREEZE_WAIT_MS};
use chain_tx::codes;
use chain_tx::hash::address_word;
use chain_tx::ops::{MATTER_REP, TARGET_PRINCIPAL};

use super::*;
use crate::ratings::lists;
use crate::tdh::HeldLists;
use crate::typed::{put, AddressBinding, RatingTotal};

const C: B32 = [0x4e; 32];
const FOUNDER: B32 = [0xd0; 32];
const W: [u8; 20] = [0x14; 20];
const T: u64 = 1_800_582_900_000;
const E18: u128 = 1_000_000_000_000_000_000;

fn code(r: Result<Champion, Fail>) -> u16 {
    match r {
        Ok(_) => codes::OK,
        Err(Fail::Rule(r)) => r.code,
        Err(Fail::Stop(e)) => panic!("stopped: {e:?}"),
    }
}

fn record() -> Champion {
    Champion { founder: FOUNDER, charter_hash: [2; 32], daily_out_cap: 50 * E18, ..Champion::default() }
}

/// C, a champion with W its one wallet, signed and marked, its Champion
/// `rec` and REP total `rep`.
fn state(rec: &Champion, rep: i128) -> State {
    let mut s = State::new();
    let pr =
        Principal { kind: 1, status: 1, wallets: 1, anchor: W, flags: ch::PRINCIPAL_CHAMPION, ..Principal::default() };
    put(&mut s, &keys::principal(&C), &pr).unwrap();
    put(&mut s, &keys::bound_at(&C, 0), &BoundAt { address: W }).unwrap();
    put(&mut s, &keys::address_binding(&W), &AddressBinding { principal_id: C, via: 1, ..Default::default() }).unwrap();
    prove(&mut s, &W).unwrap();
    mark_wallet(&mut s, &W).unwrap();
    put(&mut s, &keys::champion(&C), rec).unwrap();
    let k = keys::rating_total(TARGET_PRINCIPAL, &C, MATTER_REP, &lists::ALL);
    put(&mut s, &k, &RatingTotal { sum: rep, raters: 1 }).unwrap();
    s
}

fn whose() -> Whose {
    Whose { champion: C, wallet: W, via_wallet: false }
}

/// A champion's wallet's Receivable: version 2 with its flags byte, bit 0;
/// its champion is its binding's principal. Every proof keeps version 2.
#[test]
fn a_wallets_receivable_marks_it_and_proving_keeps_it() {
    let mut s = State::new();
    let w = [9; 20];
    assert_eq!(wallet_champion(&s, &w), Ok(None));
    prove(&mut s, &w).unwrap();
    let k = keys::receivable(&w);
    let v1 = s.get(&k).unwrap().unwrap();
    assert_eq!(v1, records::encode_value(keys::family::RECEIVABLE, vec![]).unwrap(), "version 1, as before");
    assert_eq!(wallet_champion(&s, &w), Ok(None));
    assert_eq!(is_champion_wallet(&s, &w), Ok(false));
    prove(&mut s, &w).unwrap();
    assert_eq!(s.get(&k).unwrap().unwrap(), v1, "a second proof writes the same bytes");
    put(&mut s, &keys::address_binding(&w), &AddressBinding { principal_id: C, via: 1, ..Default::default() }).unwrap();
    assert_eq!(wallet_champion(&s, &w), Ok(None), "a bound wallet that isn't marked");
    mark_wallet(&mut s, &w).unwrap();
    let v2 = s.get(&k).unwrap().unwrap();
    assert_eq!(records::schema_version_of(&v2), Some(2));
    assert_eq!(&v2[4..], &[ch::RECEIVABLE_CHAMPION_WALLET], "the header and the flags byte");
    assert_eq!(wallet_champion(&s, &w), Ok(Some(C)), "its binding's principal");
    assert_eq!(is_champion_wallet(&s, &w), Ok(true));
    // A wallet imported that never signed, with no Receivable: marked
    // all the same.
    let never = [6; 20];
    put(&mut s, &keys::address_binding(&never), &AddressBinding { principal_id: C, via: 1, ..Default::default() })
        .unwrap();
    mark_wallet(&mut s, &never).unwrap();
    assert_eq!(wallet_champion(&s, &never), Ok(Some(C)));
    // A marked wallet with no binding, which no rule leaves, names zero,
    // which step 9 refuses as frozen.
    let unbound = [5; 20];
    mark_wallet(&mut s, &unbound).unwrap();
    assert_eq!(wallet_champion(&s, &unbound), Ok(Some(ZERO32)));
    let z = Whose { champion: ZERO32, wallet: unbound, via_wallet: true };
    assert_eq!(code(check(&s, &HeldLists::new(), &z, T)), codes::CHAMPION_FROZEN);
    // A version 2 value whose flags are 0 or set a bit no rule defines,
    // which no writer writes, is malformed: a broken record, never a
    // wallet that isn't marked.
    for (b, flags) in [(4u8, 0u8), (3, 4), (2, 0x80)] {
        let bad = [b; 20];
        chain_state::state::StateWrite::set(&mut s, &keys::receivable(&bad), vec![0x09, 0x04, 0x00, 0x02, flags])
            .unwrap();
        assert!(is_champion_wallet(&s, &bad).is_err(), "flags {flags}");
        assert!(wallet_champion(&s, &bad).is_err(), "flags {flags}");
        assert!(records::write_in(&mut s, &keys::receivable(&bad), 2, vec![Value::Uint(u128::from(flags))]).is_err());
    }
    // Rule version 18's bit 1, APPROVAL_SIGNER, a contract wallet's, makes
    // no champion's wallet: the check reads bit 0 alone.
    for (b, flags, marked) in [(0x21u8, 2u8, false), (0x23, 3, true)] {
        let w2 = [b; 20];
        records::write_in(&mut s, &keys::receivable(&w2), 2, vec![Value::Uint(u128::from(flags))]).unwrap();
        assert_eq!(is_champion_wallet(&s, &w2), Ok(marked), "flags {flags}");
    }
    // A proof, the envelope's or a claim's from rule version 17, keeps
    // version 2.
    prove(&mut s, &w).unwrap();
    assert_eq!(s.get(&k).unwrap().unwrap(), v2);
    assert!(records::exists(&s, &k).unwrap(), "every reader that asks whether it exists still finds it");
    prove_claimant(&mut s, &w, true).unwrap();
    assert_eq!(s.get(&k).unwrap().unwrap(), v2);
    // PENDING_CLAIM's proof below 17 writes version 1 whole, as it always
    // did; no champion exists there.
    let other = [8; 20];
    prove_claimant(&mut s, &other, false).unwrap();
    assert_eq!(s.get(&keys::receivable(&other)).unwrap().unwrap(), v1);
    prove_claimant(&mut s, &other, true).unwrap();
    assert_eq!(s.get(&keys::receivable(&other)).unwrap().unwrap(), v1);
}

/// Step 9's order: the record's freeze, the live score, the pause; each
/// inadmissible.
#[test]
fn step_9s_checks_in_order() {
    let held = HeldLists::new();
    let ok = record();
    assert_eq!(code(check(&state(&ok, 0), &held, &whose(), T)), codes::OK, "a score of 0 is not below zero");
    assert_eq!(check(&state(&ok, 0), &held, &whose(), T).unwrap(), ok);
    assert_eq!(code(check(&state(&ok, -1), &held, &whose(), T)), codes::CHAMPION_FROZEN, "the live score");
    let frozen = Champion { frozen_since_ms: T - 10, clear_at_ms: T + 1, ..record() };
    assert_eq!(code(check(&state(&frozen, 5), &held, &whose(), T)), codes::CHAMPION_FROZEN, "a millisecond before");
    assert_eq!(code(check(&state(&frozen, 5), &held, &whose(), T + 1)), codes::OK, "at the freeze's end");
    let paused = Champion { paused: 1, ..record() };
    assert_eq!(code(check(&state(&paused, 0), &held, &whose(), T)), codes::CHAMPION_PAUSED);
    let both = Champion { paused: 1, frozen_since_ms: T, ..record() };
    assert_eq!(code(check(&state(&both, 0), &held, &whose(), T)), codes::CHAMPION_FROZEN, "the freeze first");
    assert_eq!(
        code(check(&state(&paused, -1), &held, &whose(), T)),
        codes::CHAMPION_FROZEN,
        "the score before the pause"
    );
    // No Champion record behind the mark: refused, never a stop.
    let mut s = state(&ok, 0);
    records::remove(&mut s, &keys::champion(&C)).unwrap();
    assert_eq!(code(check(&s, &held, &whose(), T)), codes::CHAMPION_FROZEN);
    let nobody = Whose { champion: chain_tx::hash::ZERO32, ..whose() };
    assert_eq!(code(check(&state(&ok, 0), &held, &nobody, T)), codes::CHAMPION_FROZEN);
}

/// The cap at step 9 (`outToday` and `maxFee`) and after the handler (the
/// net fall too), each at its equality and one base unit past it; a new
/// UTC day starts at 0.
#[test]
fn the_daily_cap() {
    let fee = E18 / 2;
    let day = ch::utc_day(T);
    let r = Champion { out_day: day, out_today: 16 * E18, ..record() };
    assert!(check_cap(&r, 34 * E18, T).is_ok());
    assert!(check_cap(&r, 34 * E18 + 1, T).is_err());
    assert_eq!(check_cap(&r, 34 * E18 + 1, T), Err(Fail::Rule(Reject::header(codes::DAILY_OUT, 13))), "maxFee");
    let next_day = (u64::from(day) + 1) * ch::DAY_MS;
    assert!(check_cap(&r, 50 * E18, next_day).is_ok(), "a new day's outToday is 0");

    let mut s = state(&r, 0);
    let after_env = envelope(&mut s, &whose(), r.clone(), fee, T).unwrap();
    assert_eq!((after_env.out_day, after_env.out_today), (day, 16 * E18 + fee));
    assert_eq!(typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap(), after_env);
    // 33.5 more is exactly 50; a base unit more passes it.
    let fall = 33 * E18 + E18 / 2;
    let ok = after_handler(&after_env, 100 * E18, 100 * E18 - fall).unwrap();
    assert_eq!(ok.out_today, 50 * E18);
    assert_eq!(
        after_handler(&after_env, 100 * E18, 100 * E18 - fall - 1),
        Err(Fail::Rule(Reject::new(codes::DAILY_OUT)))
    );
    // Holdings that rose count nothing.
    assert_eq!(after_handler(&after_env, 5, 9).unwrap().out_today, after_env.out_today);
    // The envelope on a new day starts from 0.
    let fresh = envelope(&mut s, &whose(), r, fee, next_day).unwrap();
    assert_eq!((fresh.out_day, fresh.out_today), (day + 1, fee));
}

#[test]
fn holdings_are_the_wallets_and_the_champions_own() {
    let cur = [7; 32];
    let mut s = state(&record(), 0);
    assert_eq!(holdings(&s, &whose(), &cur), Ok(0));
    put(&mut s, &keys::balance(HolderKind::Address, &address_word(&W), &cur), &Balance { amount: 30 }).unwrap();
    put(&mut s, &keys::balance(HolderKind::Principal, &C, &cur), &Balance { amount: 12 }).unwrap();
    put(&mut s, &keys::balance(HolderKind::Address, &address_word(&W), &[8; 32]), &Balance { amount: 99 }).unwrap();
    assert_eq!(holdings(&s, &whose(), &cur), Ok(42), "the currency alone");
}

/// The freeze rule over state: a score below zero freezes, back at zero
/// it clears 7 days on, and nothing moves for an id with no Champion.
#[test]
fn the_freeze_rule_writes_only_when_the_freeze_moves() {
    let held = HeldLists::new();
    let mut s = state(&record(), -1);
    assert_eq!(run_rule(&mut s, &held, &C, T), Ok(true));
    let f = typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap().freeze();
    assert_eq!(f, Freeze { frozen_since_ms: T, clear_at_ms: 0 });
    assert_eq!(run_rule(&mut s, &held, &C, T + 5), Ok(false), "still below zero, frozen: nothing to write");
    let k = keys::rating_total(TARGET_PRINCIPAL, &C, MATTER_REP, &lists::ALL);
    put(&mut s, &k, &RatingTotal { sum: 0, raters: 1 }).unwrap();
    assert_eq!(run_rule(&mut s, &held, &C, T + 60), Ok(true));
    let c = typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap();
    assert_eq!(c.clear_at_ms, T + 60 + UNFREEZE_WAIT_MS);
    assert_eq!(run_rule(&mut s, &held, &[1; 32], T), Ok(false), "no Champion");
}

/// The daily champion pass: nothing before the first champion makes
/// ChampionScan; nothing until the rating scan has finished the current
/// TDH day, past the last pass's; then a champion a unit down ChampionAt,
/// the first unit whatever the budget, the freeze rule with the live
/// score; at the list's end the pass ends with its day; then nothing until
/// a later day.
#[test]
fn the_champion_pass_walks_every_champion_once_a_day() {
    use chain_tx::work::champions::PASS_UNIT;
    use typed::ChampionScan;
    let mut held = HeldLists::new();
    let mut s = state(&record(), -5);
    let day = 20_800;
    let lists = held.insert_lists(day, crate::tdh::Lists::default()).unwrap();
    put(&mut s, &keys::tdh_day(day), &lists.tdh_day()).unwrap();
    put(&mut s, &keys::meta(), &typed::Meta { tdh_cycle_current: day }).unwrap();
    put(&mut s, &keys::rating_scan(), &typed::RatingScan { finished_day: day, ..Default::default() }).unwrap();
    // No ChampionScan: nothing, and nothing written.
    let k = keys::champion_scan();
    assert_eq!(scan(&mut s, &held, 1_000_000, T), Ok(0));
    assert!(!records::exists(&s, &k).unwrap());
    let d: B32 = [0x5d; 32];
    let waiting = Champion { frozen_since_ms: T - 10, ..record() };
    put(&mut s, &keys::champion(&d), &waiting).unwrap();
    put(&mut s, &keys::champion_at(0), &typed::ChampionAt { champion: C }).unwrap();
    put(&mut s, &keys::champion_at(1), &typed::ChampionAt { champion: d }).unwrap();
    let idle = ChampionScan { count: 2, scan_day: 0, next: 0, finished_day: day - 1 };
    put(&mut s, &k, &idle).unwrap();
    // The rating scan hasn't finished the day: nothing starts.
    put(&mut s, &keys::rating_scan(), &typed::RatingScan { finished_day: day - 1, ..Default::default() }).unwrap();
    assert_eq!(scan(&mut s, &held, 1_000_000, T), Ok(0));
    assert_eq!(typed::get::<ChampionScan, _>(&s, &k).unwrap(), idle);
    put(&mut s, &keys::rating_scan(), &typed::RatingScan { finished_day: day, ..Default::default() }).unwrap();
    // A budget of 1 RU: the pass starts and its first unit runs, the last
    // champion first.
    assert_eq!(scan(&mut s, &held, 1, T), Ok(PASS_UNIT));
    assert_eq!(typed::get::<ChampionScan, _>(&s, &k).unwrap(), ChampionScan { scan_day: day, next: 1, ..idle });
    let d_now = typed::get::<Champion, _>(&s, &keys::champion(&d)).unwrap();
    assert_eq!(d_now.clear_at_ms, T + UNFREEZE_WAIT_MS, "its score at 0: the 7 days start");
    // Room for both: the one left, then the pass ends with its day.
    assert_eq!(scan(&mut s, &held, 1_000_000, T), Ok(PASS_UNIT));
    let c_now = typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap();
    assert_eq!(c_now.freeze(), Freeze { frozen_since_ms: T, clear_at_ms: 0 }, "a score below zero freezes it");
    let done = ChampionScan { count: 2, scan_day: 0, next: 0, finished_day: day };
    assert_eq!(typed::get::<ChampionScan, _>(&s, &k).unwrap(), done);
    assert_eq!(scan(&mut s, &held, 1_000_000, T), Ok(0), "done until a later day");
    assert_eq!(typed::get::<ChampionScan, _>(&s, &k).unwrap(), done);
}

/// With no RatingScan, the pass has no rating scan to wait for: 5.6 runs
/// its scan only while that record exists.
#[test]
fn with_no_rating_scan_the_pass_waits_for_none() {
    use chain_tx::work::champions::PASS_UNIT;
    use typed::ChampionScan;
    let mut held = HeldLists::new();
    let mut s = state(&record(), 0);
    let day = 20_800;
    let lists = held.insert_lists(day, crate::tdh::Lists::default()).unwrap();
    put(&mut s, &keys::tdh_day(day), &lists.tdh_day()).unwrap();
    put(&mut s, &keys::meta(), &typed::Meta { tdh_cycle_current: day }).unwrap();
    put(&mut s, &keys::champion_at(0), &typed::ChampionAt { champion: C }).unwrap();
    let k = keys::champion_scan();
    let idle = ChampionScan { count: 1, scan_day: 0, next: 0, finished_day: day - 1 };
    put(&mut s, &k, &idle).unwrap();
    assert!(!records::exists(&s, &keys::rating_scan()).unwrap());
    assert_eq!(scan(&mut s, &held, 1_000_000, T), Ok(PASS_UNIT));
    assert_eq!(typed::get::<ChampionScan, _>(&s, &k).unwrap(), ChampionScan { finished_day: day, ..idle });
}

/// One key signs at a time (rule version 18), at C, a champion, for a
/// key-type-2 key. Not released: NOT_RELEASED naming header field 4,
/// whatever term key is stored. Released at T: the block's term's key
/// signs, or the term before's while the block's term has none stored;
/// every other key is TERM_CLOSED naming header field 4. So a key stored
/// for the next term signs nothing before that term starts, the old key
/// nothing once the new term's key is stored, and a key two terms back
/// nothing. A block before the release has no term: TERM_CLOSED. Under
/// rule version 17's rule set, at key type 1 and at a principal that is
/// no champion the rule doesn't run.
#[test]
fn the_one_key_rule() {
    use chain_tx::champion_keys::CHAMPION_TERM_MS as TERM;
    const K: B32 = [0x6e; 32];
    const K2: B32 = [0x6f; 32];
    const OTHER: B32 = [0x70; 32];
    let champs = Rules::champions_preview([0x53; 32]);
    let r17 = chain_tx::cosign::opened(Rules { version: chain_tx::cosign::FROM_RULE_VERSION, ..champs }, 17);
    let r18 = ck::opened(Rules { version: ck::RULE_VERSION, ..r17.clone() });
    assert!(r18.champion_keys() && !r17.champion_keys());
    let pr = typed::get::<Principal, _>(&state(&record(), 0), &keys::principal(&C)).unwrap();
    assert!(pr.is_champion());
    let h = |key: B32| TxHeader { principal: C, key_type: 2, key_id: key, ..TxHeader::default() };
    let rule = |s: &State, key: B32, t: u64| one_key(s, &r18, &h(key), &pr, t);
    let not_released: Result<(), Fail> = Err(Fail::Rule(Reject::header(codes::NOT_RELEASED, 4)));
    let closed: Result<(), Fail> = Err(Fail::Rule(Reject::header(codes::TERM_CLOSED, 4)));
    assert_eq!(Reject::header(codes::NOT_RELEASED, 4).detail, 0x0104_0000);
    let store = |s: &mut State, term: u32, key: B32| {
        let tk = ChampionTermKey { key_id: key, grant_id: [0x7e; 32], time_ms: T };
        put(s, &keys::champion_term_key(&C, term), &tk).unwrap();
    };
    let released = |at: u64| {
        let mut s = state(&record(), 0);
        put(&mut s, &keys::champion_release(&C), &ChampionRelease { slot: 1, time_ms: at }).unwrap();
        s
    };
    // Not released, a term key stored or not.
    let mut s = state(&record(), 0);
    assert_eq!(rule(&s, K, T), not_released);
    store(&mut s, 0, K);
    assert_eq!(rule(&s, K, T), not_released);
    // Released at T: term 0 with no key, then with K.
    let mut s = released(T);
    assert_eq!(rule(&s, K, T), closed);
    store(&mut s, 0, K);
    assert_eq!((rule(&s, K, T), rule(&s, K, T + TERM - 1)), (Ok(()), Ok(())));
    assert_eq!(rule(&s, OTHER, T), closed);
    // Term 1 with no key: term 0's signs, and no other.
    assert_eq!((rule(&s, K, T + TERM), rule(&s, OTHER, T + TERM)), (Ok(()), closed.clone()));
    // Term 2 with none for terms 1 and 2: term 0's key no longer signs.
    assert_eq!(rule(&s, K, T + 2 * TERM), closed);
    // K2 stored for term 1: it signs nothing in term 0, where K signs,
    // and from term 1 it signs and K doesn't.
    store(&mut s, 1, K2);
    assert_eq!((rule(&s, K, T), rule(&s, K2, T)), (Ok(()), closed.clone()));
    assert_eq!((rule(&s, K2, T + TERM), rule(&s, K, T + TERM)), (Ok(()), closed.clone()));
    // Term 2 with none stored: term 1's key, the term before's.
    assert_eq!((rule(&s, K2, T + 2 * TERM), rule(&s, K, T + 2 * TERM)), (Ok(()), closed.clone()));
    // A block before the release: no term, closed.
    let mut s = released(T + 1);
    store(&mut s, 0, K);
    assert_eq!(rule(&s, K, T), closed);
    assert_eq!(rule(&s, K, T + 1), Ok(()));
    // Where the rule doesn't run: nothing refused.
    let bare = state(&record(), 0);
    assert_eq!(one_key(&bare, &r17, &h(OTHER), &pr, T), Ok(()), "rule version 17");
    let wallet = TxHeader { key_type: 1, ..h(OTHER) };
    assert_eq!(one_key(&bare, &r18, &wallet, &pr, T), Ok(()), "key type 1");
    let none = Principal { flags: 0, ..pr };
    assert_eq!(one_key(&bare, &r18, &h(OTHER), &none, T), Ok(()), "no champion");
}

// ------------------------------------------------- through step 9 and 10

mod pipeline {
    //! A champion's wallet's transfers through `tx::execute` under the
    //! champions' preview, and the same state under a rule set without
    //! them.

    use chain_state::keys::{self, HolderKind};
    use chain_state::State;
    use chain_tx::codes::{self, Reject};
    use chain_tx::hash::{address_word, B32, ZERO32};
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
    use chain_tx::rules::Rules;

    use super::{record, state, C, E18, W};
    use crate::handlers::testkit::admitted;
    use crate::params::{Block, Env, Params};
    use crate::tdh::HeldLists;
    use crate::tx::{execute, Executed, TxOutcome};
    use crate::typed::{self, put, Balance, Champion, IdentityImport};

    const R: [u8; 20] = [0x77; 20];
    const T: u64 = 1_800_582_900_000;
    static NO_TDH: HeldLists = HeldLists::new();

    fn params(champions: bool) -> Params {
        let r = Rules::champions_preview([0x53; 32]);
        if champions {
            return Params::new(r);
        }
        let mut before = r;
        before.define(chain_tx::versions::definition(chain_tx::champions::RULE_VERSION - 1).unwrap());
        Params::new(before)
    }

    /// The champion's state with W holding 100 in the currency and R a
    /// wallet that has signed.
    /// `state`, W's 100 in the currency, R proven, and the identity import
    /// done, so a transaction at the champion's own principal passes the
    /// import's gate.
    fn world(p: &Params, rec: &Champion, rep: i128) -> State {
        let mut s = state(rec, rep);
        let k = keys::balance(HolderKind::Address, &address_word(&W), &p.currency_asset);
        put(&mut s, &k, &Balance { amount: 100 * E18 }).unwrap();
        crate::champions::prove(&mut s, &R).unwrap();
        let done = IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
        put(&mut s, &keys::identity_import(), &done).unwrap();
        s
    }

    fn transfer(p: &Params, nonce: u64, amount: u128) -> chain_tx::envelope::Admitted {
        let h = TxHeader {
            rule_version: chain_tx::champions::RULE_VERSION,
            principal: ZERO32,
            key_type: 1,
            key_id: address_word(&W),
            nonce,
            max_fee: E18 / 2,
            max_work: 5_000_000,
            ..TxHeader::default()
        };
        let op = Op::BalanceTransfer(BalanceTransfer {
            asset_id: p.currency_asset,
            amount,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&R),
            memo: ZERO32,
        });
        admitted(&h, &op)
    }

    fn run(s: &mut State, p: &Params, nonce: u64, amount: u128) -> TxOutcome {
        let ordinal = crate::EntryOrdinal::new();
        let env = Env { block: Block { height: 20, time_ms: T }, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
        let out = execute(&*s, &env, &transfer(p, nonce, amount)).unwrap();
        if let TxOutcome::Executed(e) = &out {
            s.apply(&e.diff).unwrap();
        }
        out
    }

    fn executed(o: TxOutcome) -> Executed {
        match o {
            TxOutcome::Executed(e) => e,
            other => panic!("not executed: {other:?}"),
        }
    }

    fn champion(s: &State) -> Champion {
        typed::get::<Champion, _>(s, &keys::champion(&C)).unwrap()
    }

    fn wallet_balance(s: &State, p: &Params) -> u128 {
        let k = keys::balance(HolderKind::Address, &address_word(&W), &p.currency_asset);
        typed::get::<Balance, _>(s, &k).unwrap().amount
    }

    /// The cap through the pipeline: maxFee counted at admission whatever
    /// the handler does, the handler's net fall after it, DAILY_OUT a
    /// handler's failure past the cap and step 9's once maxFee alone
    /// passes it; equality admitted.
    #[test]
    fn the_cap_through_steps_9_and_10() {
        let p = params(true);
        let mut s = world(&p, &record(), 0);
        let day = chain_tx::champions::utc_day(T);
        let e = executed(run(&mut s, &p, 0, 40 * E18));
        assert_eq!(e.code, codes::OK);
        assert_eq!((champion(&s).out_day, champion(&s).out_today), (day, 40 * E18 + E18 / 2));
        assert_eq!(wallet_balance(&s, &p), 60 * E18);
        // 41 after this one's maxFee, 9.5 more passes 50: the handler fails,
        // charged, its transfer undone, maxFee still counted.
        let e = executed(run(&mut s, &p, 1, 9 * E18 + E18 / 2));
        assert_eq!((e.code, e.detail), (codes::DAILY_OUT, 0));
        assert_eq!(wallet_balance(&s, &p), 60 * E18);
        assert_eq!(champion(&s).out_today, 41 * E18);
        // 41.5 and 8.5 is exactly 50.
        assert_eq!(executed(run(&mut s, &p, 2, 8 * E18 + E18 / 2)).code, codes::OK);
        assert_eq!(champion(&s).out_today, 50 * E18);
        // The cap reached: maxFee alone passes it, at step 9, naming it.
        assert_eq!(run(&mut s, &p, 3, 1), TxOutcome::Inadmissible(Reject::header(codes::DAILY_OUT, 13)));
    }

    /// The cap after the handler reads the Champion as the handler left
    /// it, and the write after the handler changes only outToday. No
    /// transaction reaches this today: step 6 refuses a CHAMPION_CREATE
    /// whose champion is its founder, and no one rates itself. So the
    /// state, a champion its own founder, is made by hand, to run a handler
    /// that rewrites its own transaction's champion's record: the new
    /// charter and cap stay beside the envelope's outDay and outToday.
    #[test]
    fn the_write_after_the_handler_keeps_the_handlers() {
        use chain_tx::champions::{ChampionUpdate, UPDATE_CAP, UPDATE_CHARTER};
        let p = params(true);
        let own = Champion { founder: C, ..record() };
        let mut s = world(&p, &own, 0);
        let k = keys::balance(HolderKind::Principal, &C, &p.currency_asset);
        put(&mut s, &k, &Balance { amount: 10 * E18 }).unwrap();
        let h = TxHeader {
            rule_version: chain_tx::champions::RULE_VERSION,
            principal: C,
            key_type: 1,
            key_id: address_word(&W),
            nonce: 0,
            max_fee: E18 / 2,
            max_work: 5_000_000,
            ..TxHeader::default()
        };
        let op = Op::ChampionUpdate(ChampionUpdate {
            champion: C,
            fields: UPDATE_CHARTER | UPDATE_CAP,
            charter_hash: [3; 32],
            daily_out_cap: 20 * E18,
            paused: 0,
        });
        let ordinal = crate::EntryOrdinal::new();
        let env = Env { block: Block { height: 20, time_ms: T }, params: &p, tdh: &NO_TDH, entry_ordinal: &ordinal };
        let e = executed(execute(&s, &env, &admitted(&h, &op)).unwrap());
        assert_eq!((e.code, e.detail), (codes::OK, 0));
        s.apply(&e.diff).unwrap();
        let day = chain_tx::champions::utc_day(T);
        let updated =
            Champion { charter_hash: [3; 32], daily_out_cap: 20 * E18, out_day: day, out_today: E18 / 2, ..own };
        assert_eq!(champion(&s), updated);
    }

    #[test]
    fn a_frozen_or_paused_champions_wallet_is_refused_at_step_9() {
        let p = params(true);
        let mut s = world(&p, &record(), -1);
        assert_eq!(run(&mut s, &p, 0, E18), TxOutcome::Inadmissible(Reject::new(codes::CHAMPION_FROZEN)));
        let frozen = Champion { frozen_since_ms: T - 1, ..record() };
        let mut s = world(&p, &frozen, 5);
        assert_eq!(run(&mut s, &p, 0, E18), TxOutcome::Inadmissible(Reject::new(codes::CHAMPION_FROZEN)));
        let paused = Champion { paused: 1, ..record() };
        let mut s = world(&p, &paused, 5);
        assert_eq!(run(&mut s, &p, 0, E18), TxOutcome::Inadmissible(Reject::new(codes::CHAMPION_PAUSED)));
        assert_eq!(champion(&s), paused, "nothing written");
    }

    /// Below the champions' rule version the same marked state runs as
    /// before: no check, no Champion write.
    #[test]
    fn without_the_champions_nothing_is_checked_or_written() {
        let p = params(false);
        assert!(!p.rules.champions());
        let frozen = Champion { frozen_since_ms: T - 1, paused: 1, daily_out_cap: 1, ..record() };
        let mut s = world(&p, &frozen, -1);
        let e = executed(run(&mut s, &p, 0, 90 * E18));
        assert_eq!(e.code, codes::OK);
        assert!(!e.diff.contains_key(&keys::champion(&C)));
        assert_eq!(champion(&s), frozen);
        assert_eq!(wallet_balance(&s, &p), 10 * E18);
    }

    /// The least maxWork step 9 admits for W's transfer of 1 under `p` at
    /// `principal`, found by halving: below it, 0x1009 naming header field
    /// 14, inadmissible.
    fn least(p: &Params, principal: B32) -> u64 {
        let admits = |max_work: u64| {
            let mut s = world(p, &record(), 0);
            let own = keys::balance(HolderKind::Principal, &C, &p.currency_asset);
            put(&mut s, &own, &Balance { amount: 100 * E18 }).unwrap();
            let mut a = transfer(p, 0, E18);
            a.tx.header.principal = principal;
            a.tx.header.max_work = max_work;
            let ordinal = crate::EntryOrdinal::new();
            let env = Env { block: Block { height: 20, time_ms: T }, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
            match execute(&s, &env, &a).unwrap() {
                TxOutcome::Executed(_) => true,
                TxOutcome::Inadmissible(r) => {
                    assert_eq!(r, Reject::header(codes::WORK_EXHAUSTED, 14), "at {max_work}");
                    false
                }
            }
        };
        let (mut lo, mut hi) = (0u64, 5_000_000u64);
        assert!(admits(hi) && !admits(lo));
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if admits(mid) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        hi
    }

    /// A champion's transaction's bound counts step 9's champion checks on
    /// top of the same transaction's without the champions: 9,400 at the
    /// champion's own principal, 13,100 at principal zero, where the
    /// wallet's AddressBinding, which the envelope doesn't read there, finds
    /// the champion.
    #[test]
    fn a_champions_bound_counts_the_checks() {
        use chain_tx::work::champions::{CHECKS, CHECKS_ZERO};
        assert_eq!(least(&params(true), ZERO32), least(&params(false), ZERO32) + CHECKS_ZERO);
        assert_eq!(least(&params(true), C), least(&params(false), C) + CHECKS);
    }

    /// The meter counts the same checks (`champions::terms`' `read`): W's
    /// transfer of 1, run with room, has the opWork of the same transfer
    /// without the champions plus 13,100 at principal zero and 9,400 at the
    /// champion's own principal, as its bound has them.
    #[test]
    fn a_champions_checks_are_metered() {
        use chain_tx::work::champions::{CHECKS, CHECKS_ZERO};
        let op_work = |p: &Params, principal: B32| {
            let mut s = world(p, &record(), 0);
            let own = keys::balance(HolderKind::Principal, &C, &p.currency_asset);
            put(&mut s, &own, &Balance { amount: 100 * E18 }).unwrap();
            let mut a = transfer(p, 0, E18);
            a.tx.header.principal = principal;
            let ordinal = crate::EntryOrdinal::new();
            let env = Env { block: Block { height: 20, time_ms: T }, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
            let e = executed(execute(&s, &env, &a).unwrap());
            assert_eq!((e.code, e.detail), (codes::OK, 0), "at {principal:?}");
            e.op_work
        };
        let (with, without) = (params(true), params(false));
        assert_eq!(op_work(&with, ZERO32), op_work(&without, ZERO32) + CHECKS_ZERO);
        assert_eq!(op_work(&with, C), op_work(&without, C) + CHECKS);
    }

    /// Where step 9's champion checks charge the wallet's AddressBinding
    /// (`champions::binding_charged`). The spec's
    /// `prices.championChecksByRuleVersion` has one row, 17's, where
    /// co-signing opens: {c 9,400, zero 13,100, shared 13,100}, here rule
    /// version 17's rule set, the champions' preview with co-signing
    /// opened. The preview itself, which only a test composes, runs the
    /// champions without co-signing and reads the binding at a shared
    /// account's principal without charging it: {9,400, 13,100, 9,400},
    /// no rule version's figures. With no champion found, a shared
    /// account's principal charges none.
    #[test]
    fn binding_charged_at_zero_and_from_17_at_shared() {
        use crate::champions::{binding_charged, Whose};
        use chain_tx::work::champions::checks;
        const SA: B32 = [0x5d; 32];
        let champs = params(true).rules;
        let r17 = chain_tx::cosign::opened(champs.clone(), champs.version);
        assert!(!champs.wallet_cosign_open() && r17.wallet_cosign_open() && r17.champions());
        let own = Whose { champion: C, wallet: W, via_wallet: false };
        let via = Whose { champion: C, wallet: W, via_wallet: true };
        let at = |r: &Rules| {
            let price = |p: B32, w: &Whose| checks(binding_charged(r, &p, Some(w)));
            [price(C, &own), price(ZERO32, &via), price(SA, &via)]
        };
        // The preview's own figures, which no row of the spec's gives.
        assert_eq!(at(&champs), [9_400, 13_100, 9_400]);
        // The spec's row for rule version 17.
        assert_eq!(at(&r17), [9_400, 13_100, 13_100]);
        assert!(!binding_charged(&r17, &SA, None));
    }

    /// The same prices from the spec's file itself: chain-tx's pinned
    /// vectors-champions.json, `prices.championChecksByRuleVersion`, whose
    /// one row is rule version 17's, set against what step 9 charges at c,
    /// at zero and at a shared account's principal under rule version 17's
    /// rule set, the champions' preview with co-signing opened
    /// ("Founder-run champions: rule version 17", "Records and work",
    /// the draft rules).
    #[test]
    fn binding_charged_as_the_spec_file_prices_it() {
        use crate::champions::{binding_charged, Whose};
        use chain_tx::work::champions::checks;
        const SA: B32 = [0x5d; 32];
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../chain-tx/vectors/spec/vectors-champions.json");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let by = v["prices"]["championChecksByRuleVersion"].as_object().expect("the prices by rule version");
        let champs = params(true).rules;
        let r17 = chain_tx::cosign::opened(champs.clone(), champs.version);
        let own = Whose { champion: C, wallet: W, via_wallet: false };
        let via = Whose { champion: C, wallet: W, via_wallet: true };
        assert_eq!(by.len(), 1, "rule version 17 only");
        let row = by["17"].as_object().expect("rule version 17");
        let mut names: Vec<&str> = row.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["c", "shared", "zero"], "rule version 17's principals");
        for (name, p, w) in [("c", C, &own), ("zero", ZERO32, &via), ("shared", SA, &via)] {
            let want = row[name].as_u64().unwrap();
            assert_eq!(checks(binding_charged(&r17, &p, Some(w))), want, "rule version 17 at {name}");
        }
    }

    /// K, a champion's wallet, signs a transfer of SA, a shared account
    /// with K its one member, as entry 0: a champion's transaction, found
    /// through K's Receivable, at a principal where the envelope reads no
    /// binding. The least maxWork step 9 admits in execution, from signed
    /// bytes, on top of the same transfer's without the champions: 9,400
    /// under the champions' preview, which runs them without co-signing
    /// and reads K's AddressBinding without charging it, and 13,100 under
    /// rule version 17's rule set, co-signing opened, which charges it
    /// (`champions::binding_charged`), in the bound and the meter alike:
    /// the least maxWork, and the meter's opWork at it, each that much
    /// above its twin's.
    #[test]
    fn a_champions_wallet_signing_for_a_shared_account() {
        use crate::typed::{AccountPolicy, AddressBinding, BoundAt, Principal, RatingTotal};
        use chain_tx::envelope::SignedTx;
        use chain_tx::ops::{MATTER_REP, TARGET_PRINCIPAL};
        use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
        use chain_tx::testing::Wallet;
        use chain_tx::work::champions::{CHECKS, CHECKS_ZERO};

        const SA: B32 = [0x5d; 32];
        let k = Wallet::from_seed(b"binding charge: K's wallet, a champion's");
        let kw = k.address();
        // C a champion with K its one wallet, as `state` has W, its REP
        // total 0; R proven, as `world` has it; SA a shared account, K its
        // one member; SA and K each holding 100 in the currency; the
        // identity import done.
        let world = |p: &Params| {
            let mut s = State::new();
            let done = IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
            put(&mut s, &keys::identity_import(), &done).unwrap();
            let flags = chain_tx::champions::PRINCIPAL_CHAMPION;
            let pr = Principal { kind: 1, status: 1, wallets: 1, anchor: kw, flags, ..Principal::default() };
            put(&mut s, &keys::principal(&C), &pr).unwrap();
            put(&mut s, &keys::bound_at(&C, 0), &BoundAt { address: kw }).unwrap();
            let binding = AddressBinding { principal_id: C, via: 1, ..Default::default() };
            put(&mut s, &keys::address_binding(&kw), &binding).unwrap();
            crate::champions::prove(&mut s, &kw).unwrap();
            crate::champions::mark_wallet(&mut s, &kw).unwrap();
            crate::champions::prove(&mut s, &R).unwrap();
            put(&mut s, &keys::champion(&C), &record()).unwrap();
            let rep = keys::rating_total(TARGET_PRINCIPAL, &C, MATTER_REP, &crate::ratings::lists::ALL);
            put(&mut s, &rep, &RatingTotal { sum: 0, raters: 1 }).unwrap();
            let shared = Principal { kind: Principal::SHARED, status: 1, ..Principal::default() };
            put(&mut s, &keys::principal(&SA), &shared).unwrap();
            let one = vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
            let members = vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(&kw) }];
            let policy = Policy::from_rules(members, vec![(class::MONEY, one.clone()), (class::POLICY, one)]);
            crate::policy::put(&mut s, &SA, &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
            let held = [
                keys::balance(HolderKind::Principal, &SA, &p.currency_asset),
                keys::balance(HolderKind::Address, &address_word(&kw), &p.currency_asset),
            ];
            for key in held {
                put(&mut s, &key, &Balance { amount: 100 * E18 }).unwrap();
            }
            s
        };
        let signed = |p: &Params, max_work: u64| {
            let header = TxHeader {
                rule_version: p.rules.version,
                principal: SA,
                key_type: 1,
                key_id: address_word(&kw),
                not_before: T - 1_000,
                expires_at: T + 60_000,
                fee_mode: 3,
                max_fee: E18 / 2,
                max_work,
                ..TxHeader::default()
            };
            let op = Op::BalanceTransfer(BalanceTransfer {
                asset_id: p.currency_asset,
                amount: E18,
                recipient_kind: RECIPIENT_ADDRESS,
                recipient: address_word(&R),
                memo: ZERO32,
            });
            let mut tx = SignedTx {
                network_id: p.rules.network_id,
                header,
                op_type: op.code(),
                op_version: op.version(),
                body: op.to_value(),
                signatures: vec![],
            };
            let id = tx.tx_id().unwrap();
            tx.signatures = vec![k.entry(&id)];
            tx.encode().unwrap()
        };
        // Below the least, 0x1009 naming header field 14, inadmissible; at
        // it and above, the transfer runs. The least, and the meter's opWork
        // at it.
        let least = |p: &Params| {
            let s = world(p);
            let run = |max_work: u64| {
                let a = chain_tx::envelope::admit(&signed(p, max_work), &p.rules).expect("steps 1 to 6");
                let ordinal = crate::EntryOrdinal::new();
                let block = Block { height: 20, time_ms: T };
                let env = Env { block, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
                match crate::tx::execute_signed(&s, &env, &a, &[]).unwrap() {
                    TxOutcome::Executed(e) => {
                        assert_eq!(e.code, codes::OK, "at {max_work}");
                        Some(e.op_work)
                    }
                    TxOutcome::Inadmissible(r) => {
                        assert_eq!(r, Reject::header(codes::WORK_EXHAUSTED, 14), "at {max_work}");
                        None
                    }
                }
            };
            let (mut lo, mut hi) = (0u64, 5_000_000u64);
            assert!(run(hi).is_some() && run(lo).is_none());
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                if run(mid).is_some() {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            (hi, run(hi).expect("the least runs"))
        };
        let open = |p: &Params| Params::new(chain_tx::cosign::opened(p.rules.clone(), p.rules.version));
        let (champs, before) = (params(true), params(false));
        let (rv17, before17) = (open(&champs), open(&before));
        assert!(rv17.rules.champions() && rv17.rules.wallet_cosign_open() && !before17.rules.champions());
        let [(bc, wc), (nc, mc), (b17, w17), (n17, m17)] = [&champs, &before, &rv17, &before17].map(least);
        assert_eq!(bc, nc + CHECKS, "without co-signing: the binding read, not charged");
        assert_eq!(wc, mc + CHECKS, "without co-signing: the meter as the bound");
        assert_eq!(b17, n17 + CHECKS_ZERO, "rule version 17: the binding charged");
        assert_eq!(w17, m17 + CHECKS_ZERO, "rule version 17: the meter as the bound");
    }

    /// N, an identity that is no champion, R its one wallet.
    const N: B32 = [0x5e; 32];

    /// `world` with N, and every balance a fee could draw on funded.
    fn stores_world(p: &Params) -> State {
        use crate::typed::{AddressBinding, BoundAt, Principal};
        let mut s = world(p, &record(), 0);
        let pr = Principal { kind: 1, status: 1, wallets: 1, anchor: R, ..Principal::default() };
        put(&mut s, &keys::principal(&N), &pr).unwrap();
        put(&mut s, &keys::bound_at(&N, 0), &BoundAt { address: R }).unwrap();
        put(&mut s, &keys::address_binding(&R), &AddressBinding { principal_id: N, via: 1, ..Default::default() })
            .unwrap();
        let funded = [
            (HolderKind::Address, address_word(&W)),
            (HolderKind::Address, address_word(&R)),
            (HolderKind::Principal, C),
            (HolderKind::Principal, N),
        ];
        for (kind, id) in funded {
            put(&mut s, &keys::balance(kind, &id, &p.currency_asset), &Balance { amount: 100 * E18 }).unwrap();
        }
        s
    }

    /// STORE_ROOT_SET of store 0's first root at `principal`, signed by
    /// `wallet`, with `max_work`.
    fn store(principal: B32, wallet: [u8; 20], max_work: u64) -> chain_tx::envelope::Admitted {
        let h = TxHeader {
            rule_version: chain_tx::champions::RULE_VERSION,
            principal,
            key_type: 1,
            key_id: address_word(&wallet),
            max_fee: E18 / 2,
            max_work,
            ..TxHeader::default()
        };
        let mut cid = vec![0x01, 0x55, 0x12, 0x20];
        cid.extend([1; 32]);
        let body = chain_tx::champions::StoreRootSet { store: 0, flags: 0, version: 1, cid, size_bytes: 1 };
        admitted(&h, &Op::StoreRootSet(body))
    }

    /// The least maxWork step 9 admits for `store` at `principal`, found by
    /// halving, and the outcome there.
    fn least_store(p: &Params, principal: B32, wallet: [u8; 20]) -> (u64, TxOutcome) {
        let s = stores_world(p);
        let run = |max_work: u64| {
            let ordinal = crate::EntryOrdinal::new();
            let env = Env { block: Block { height: 20, time_ms: T }, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
            execute(&s, &env, &store(principal, wallet, max_work)).unwrap()
        };
        let admits = |max_work: u64| match run(max_work) {
            TxOutcome::Executed(_) => true,
            TxOutcome::Inadmissible(r) => {
                assert_eq!(r, Reject::header(codes::WORK_EXHAUSTED, 14), "at {max_work}");
                false
            }
        };
        let (mut lo, mut hi) = (0u64, 5_000_000u64);
        assert!(admits(hi) && !admits(lo));
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if admits(mid) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        (hi, run(hi))
    }

    /// A founder is no champion at step 9: FOUNDER alone on its Principal
    /// makes no champion's transaction, at its own principal or by its
    /// wallet at principal zero.
    #[test]
    fn a_founder_is_no_champion_at_step_9() {
        let p = params(true);
        let mut s = stores_world(&p);
        let k = keys::principal(&N);
        let pr = typed::get::<crate::typed::Principal, _>(&s, &k).unwrap();
        let founder = crate::typed::Principal { flags: chain_tx::champions::PRINCIPAL_FOUNDER, ..pr };
        put(&mut s, &k, &founder).unwrap();
        let mut a = transfer(&p, 0, E18);
        a.tx.header.key_id = address_word(&R);
        assert_eq!(crate::champions::of_tx(&s, &p.rules, &a), Ok(None), "by its wallet at principal zero");
        a.tx.header.principal = N;
        assert_eq!(crate::champions::of_tx(&s, &p.rules, &a), Ok(None), "at its own principal");
    }

    /// STORE_ROOT_SET's bound counts the champion checks at any principal:
    /// step 9 admits it at the same least maxWork at a champion and at an
    /// identity that is none, and there the handler's check 1 fails it,
    /// 0x100F naming header field 2.
    #[test]
    fn a_stores_bound_counts_the_checks_at_any_principal() {
        let p = params(true);
        let (at_c, _) = least_store(&p, C, W);
        let (at_n, ran) = least_store(&p, N, R);
        assert_eq!(at_n, at_c);
        let e = executed(ran);
        let no_champion = Reject::header(codes::TARGET_INACTIVE, 2);
        assert_eq!((e.code, e.detail), (no_champion.code, no_champion.detail));
    }

    /// `stores_world` with C released at `T`, so a term key's grant at C
    /// can pass.
    fn released_world(p: &Params) -> State {
        let mut s = stores_world(p);
        put(&mut s, &keys::champion_release(&C), &typed::ChampionRelease { slot: 1, time_ms: T }).unwrap();
        s
    }

    /// CAPABILITY_GRANT at C, signed by W for `p`'s rule version, as a
    /// client signs for the block's, of a key of type `key_type` from the
    /// block's time, with `max_work` and the header's notBefore the block's
    /// time.
    fn key_grant(p: &Params, key_type: u8, max_work: u64) -> chain_tx::envelope::Admitted {
        let h = TxHeader {
            rule_version: p.rules.version,
            principal: C,
            key_type: 1,
            key_id: address_word(&W),
            max_fee: E18 / 2,
            max_work,
            not_before: T,
            ..TxHeader::default()
        };
        let body = chain_tx::ops::CapabilityGrant {
            grantee_kind: chain_tx::ops::GRANTEE_KEY,
            grantee: [0x6b; 32],
            grantee_key_type: key_type,
            grantee_public_key: vec![0x6b; 32],
            ops: vec![chain_tx::ops::code::PROFILE_REPLACE],
            flags: 0,
            scopes: vec![],
            budgets: vec![],
            not_before: 0,
            expires_at: T + 90 * 86_400_000,
            accept_mode: chain_tx::ops::ACCEPT_NONE,
        };
        admitted(&h, &Op::CapabilityGrant(body))
    }

    /// The least maxWork step 9 admits for `key_grant(p, key_type, _)`
    /// under `p`, found by halving, and the outcome with room, at
    /// 5,000,000.
    fn least_key(p: &Params, key_type: u8) -> (u64, TxOutcome) {
        let s = released_world(p);
        let run = |max_work: u64| {
            let ordinal = crate::EntryOrdinal::new();
            let env = Env { block: Block { height: 20, time_ms: T }, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
            execute(&s, &env, &key_grant(p, key_type, max_work)).unwrap()
        };
        let admits = |max_work: u64| match run(max_work) {
            TxOutcome::Executed(_) => true,
            TxOutcome::Inadmissible(r) => {
                assert_eq!(r, Reject::header(codes::WORK_EXHAUSTED, 14), "at {max_work}");
                false
            }
        };
        let (mut lo, mut hi) = (0u64, 5_000_000u64);
        assert!(admits(hi) && !admits(lo));
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if admits(mid) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        (hi, run(5_000_000))
    }

    /// Rule version 17's rule set, the champions' with co-signing opened,
    /// and 18's, with champion key creation opened over it.
    fn rule_sets() -> (Params, Params) {
        use chain_tx::{champion_keys as ck, cosign};
        let champs = params(true).rules;
        let r17 = cosign::opened(Rules { version: cosign::FROM_RULE_VERSION, ..champs }, 17);
        let r18 = ck::opened(Rules { version: ck::RULE_VERSION, ..r17.clone() });
        assert!(r18.champion_keys() && !r17.champion_keys() && r17.champions());
        (Params::new(r17), Params::new(r18))
    }

    /// The least maxWork `run` admits, found by halving below 5,000,000:
    /// below it, 0x1009 naming header field 14, inadmissible.
    fn least_of(run: impl Fn(u64) -> TxOutcome) -> u64 {
        let admits = |max_work: u64| match run(max_work) {
            TxOutcome::Executed(_) => true,
            TxOutcome::Inadmissible(r) => {
                assert_eq!(r, Reject::header(codes::WORK_EXHAUSTED, 14), "at {max_work}");
                false
            }
        };
        let (mut lo, mut hi) = (0u64, 5_000_000u64);
        assert!(admits(hi) && !admits(lo));
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if admits(mid) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        hi
    }

    /// K, C's term 0 key, and K2, another key of C's, each a key-type-2
    /// session key, and their grants.
    const K: B32 = [0x6e; 32];
    const K2: B32 = [0x6f; 32];
    const G: B32 = [0x7e; 32];
    const G2: B32 = [0x7f; 32];

    /// Puts `key`, with `public_key`, into `s` as an ACTIVE key-type-2
    /// session key of C under `grant`, C's live grant to it that lists
    /// `ops`.
    fn add_key(s: &mut State, key: B32, public_key: Vec<u8>, grant: B32, ops: &[u16]) {
        use crate::typed::{Capability, SessionKey};
        let sk = SessionKey {
            key_type: 2,
            public_key,
            grant_id: grant,
            status: SessionKey::ACTIVE,
            ..SessionKey::default()
        };
        put(s, &keys::session_key(&C, &key), &sk).unwrap();
        let g = Capability {
            version: 1,
            grantor: C,
            grantee_kind: chain_tx::ops::GRANTEE_KEY,
            grantee: key,
            ops: ops.to_vec(),
            not_before: 0,
            expires_at: T + 90 * 86_400_000,
            accept_mode: 1,
            status: Capability::ACTIVE,
            ..Capability::default()
        };
        put(s, &keys::capability(&grant), &g).unwrap();
    }

    /// `released_world` with K and K2 C's keys under grants G and G2, each
    /// listing `ops`, and K stored as term 0's key.
    fn keys_world(p: &Params, ops: &[u16]) -> State {
        let mut s = released_world(p);
        add_key(&mut s, K, vec![0x6e; 32], G, ops);
        add_key(&mut s, K2, vec![0x6f; 32], G2, ops);
        let tk = typed::ChampionTermKey { key_id: K, grant_id: G, time_ms: T };
        put(&mut s, &keys::champion_term_key(&C, 0), &tk).unwrap();
        s
    }

    /// PROFILE_REPLACE of a new document at C, signed by session key `key`
    /// under `grant` for `p`'s rule version, with `max_work`.
    fn by_key(p: &Params, key: B32, grant: B32, max_work: u64) -> chain_tx::envelope::Admitted {
        let h = TxHeader {
            rule_version: p.rules.version,
            principal: C,
            key_type: 2,
            key_id: key,
            auth_ref: grant,
            max_fee: E18 / 2,
            max_work,
            ..TxHeader::default()
        };
        admitted(&h, &profile())
    }

    /// PROFILE_REPLACE of a new document, a CID.
    fn profile() -> Op {
        let mut doc_cid = vec![0x01, 0x55, 0x12, 0x20];
        doc_cid.extend([2; 32]);
        Op::ProfileReplace(chain_tx::ops::ProfileReplace { expected_version: 0, doc_cid })
    }

    /// `by_key` run under `p` in `keys_world(p, ops)` at the block's time.
    fn run_key(p: &Params, ops: &[u16], key: B32, grant: B32, max_work: u64) -> TxOutcome {
        let s = keys_world(p, ops);
        let ordinal = crate::EntryOrdinal::new();
        let env = Env { block: Block { height: 20, time_ms: T }, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
        execute(&s, &env, &by_key(p, key, grant, max_work)).unwrap()
    }

    /// The term key's grant's bound and meter at C, W's own: a key-type-2
    /// CAPABILITY_GRANT's least maxWork under rule version 18's rule set is
    /// rule version 17's plus 15,000, the term key's reads and its
    /// record's bytes (`term_key_least`); key type 1 under 18, and rule
    /// version 17 at either key type, add nothing. Run under 18 with room,
    /// the key-type-2 grant stores the term key, its opWork the key-type-1
    /// grant's plus the reads, 6,100, and its new state the record's 178
    /// bytes more. It runs with room, since step 9's bound counts none of
    /// a grant's own records (`CLIENT_WORK_MARGIN`). Each grant names its
    /// rule set's version, as a client signs for the block's.
    #[test]
    fn a_term_key_grants_bound_counts_15_000() {
        use chain_tx::work::champions::{term_key_least, TERM_KEY_BYTES, TERM_KEY_READS};
        let (p17, p18) = rule_sets();
        assert_eq!(term_key_least(&key_grant(&p18, 2, 0).op, &p18.rules), 15_000);
        let (k17, k17_1) = (least_key(&p17, 2).0, least_key(&p17, 1).0);
        let (k18, ran2) = least_key(&p18, 2);
        let (k18_1, ran1) = least_key(&p18, 1);
        assert_eq!(k18, k17 + 15_000);
        assert_eq!(k18_1, k17_1, "key type 1");
        assert_eq!(k17, k17_1, "rule version 17");
        let (e1, e2) = (executed(ran1), executed(ran2));
        assert_eq!((e1.code, e2.code), (0, 0));
        assert_eq!(e2.op_work, e1.op_work + TERM_KEY_READS);
        assert_eq!(e2.handler_bytes, e1.handler_bytes + TERM_KEY_BYTES);
        let tk = keys::champion_term_key(&C, 0);
        assert!(e2.diff.contains_key(&tk) && !e1.diff.contains_key(&tk));
    }

    /// One key signs at a time (rule version 18) through steps 9 and 10: at
    /// C, released, K its term 0 key and K2 another, each under a grant
    /// that lists PROFILE_REPLACE. Under 18 K's PROFILE_REPLACE runs and
    /// K2's is refused, TERM_CLOSED naming header field 4, inadmissible;
    /// under 17's rule set K2's runs. K's least maxWork under 18 is 17's
    /// plus the rule's 9,800, in the bound alone: with room its ruUsed is
    /// 17's, since step 9 isn't metered.
    #[test]
    fn one_key_through_step_9() {
        use chain_tx::work::champions::ONE_KEY_READS;
        let (p17, p18) = rule_sets();
        let ops = [chain_tx::ops::code::PROFILE_REPLACE];
        let e18 = executed(run_key(&p18, &ops, K, G, 5_000_000));
        assert_eq!((e18.code, e18.detail), (codes::OK, 0));
        let closed = TxOutcome::Inadmissible(Reject::header(codes::TERM_CLOSED, 4));
        assert_eq!(run_key(&p18, &ops, K2, G2, 5_000_000), closed);
        assert_eq!(Reject::header(codes::TERM_CLOSED, 4).detail, 0x0104_0000);
        assert_eq!(executed(run_key(&p17, &ops, K2, G2, 5_000_000)).code, codes::OK, "rule version 17");
        let e17 = executed(run_key(&p17, &ops, K, G, 5_000_000));
        assert_eq!(e17.code, codes::OK);
        assert_eq!(e18.ru_used, e17.ru_used, "not metered");
        let least = |p: &Params| least_of(|max_work| run_key(p, &ops, K, G, max_work));
        assert_eq!(least(&p18), least(&p17) + ONE_KEY_READS);
    }

    /// CHAMPION_LIST of C's term 0 at principal zero, signed by R, N's
    /// wallet, for `p`'s rule version, from roster index 0 of the block's
    /// day, with `max_work`: a first list as step 6 takes it.
    fn list(p: &Params, max_work: u64) -> chain_tx::envelope::Admitted {
        let h = TxHeader {
            rule_version: p.rules.version,
            principal: ZERO32,
            key_type: 1,
            key_id: address_word(&R),
            max_fee: E18 / 2,
            max_work,
            ..TxHeader::default()
        };
        let body = chain_tx::champion_keys::ChampionList {
            champion: C,
            term: 0,
            seat_table: [0x22; 32],
            attempt: 1,
            step: 1,
            turn: 1,
            digest: [0x33; 32],
            mark: 0,
            sender_day: (T / 86_400_000) as u32,
            sender_index: 0,
            seats: vec![0xff],
            out: vec![0x01],
            endorsers: vec![0xff],
            signature: vec![0xaa; 96],
        };
        admitted(&h, &Op::ChampionList(Box::new(body)))
    }

    /// A list's least maxWork through step 9 is chain-tx's
    /// (`least_max_work`): the plain bound and the list's new state at the
    /// maxRosterKeys in force, counted once. For a keyType 1 wallet at
    /// principal zero that is 255,850 at 13,796 keys and 369,600 at the
    /// bound, 32,000. A bound that left the state out, or counted it
    /// twice, would be 92,150 (205,900 at the bound) off. At the least the
    /// list runs, and with no Roster record for the block's day its
    /// handler refuses it, 0x3159 naming field 9.
    #[test]
    fn a_lists_bound_counts_its_state_once() {
        use chain_tx::work::champions::{admission_state, least_max_work};
        let (_, p18) = rule_sets();
        assert_eq!(p18.rules.max_roster_keys, 13_796);
        let at_bound = Params::new(Rules { max_roster_keys: 32_000, ..p18.rules.clone() });
        for (p, want, list_state) in [(&p18, 255_850, 92_150), (&at_bound, 369_600, 205_900)] {
            let s = released_world(p);
            let run = |max_work: u64| {
                let ordinal = crate::EntryOrdinal::new();
                let block = Block { height: 20, time_ms: T };
                let env = Env { block, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
                execute(&s, &env, &list(p, max_work)).unwrap()
            };
            let least = least_of(run);
            let a = list(p, least);
            assert_eq!(admission_state(&a.op, &p.rules), list_state);
            assert_eq!(least_max_work(&a.op, &a.tx.signatures, &p.rules), Some(least));
            assert_eq!(least, want);
            let e = executed(run(least));
            let no_roster = Reject::field(codes::LIST_SENDER, 9, 0);
            assert_eq!((e.code, e.detail), (no_roster.code, no_roster.detail));
        }
    }

    /// A key grant signed before rule version 18 (1.5's exception): under
    /// 18's rule set a key-type-2 CAPABILITY_GRANT at C, released, whose
    /// header names 16 or 17 is refused after the nonce, SIGNED_BEFORE_KEYS
    /// naming header field 1, inadmissible, so no term key, grant or nonce
    /// is written. Named 18 it runs and stores term 0's key. A key-type-1
    /// grant named 17, and a key-type-2 grant at N, which is no champion,
    /// run; a wrong nonce is refused first. Under 17's rule set the grant
    /// named 16 runs: the rule set at the block decides.
    #[test]
    fn joint_keys_never_convert_previously_signed_grants() {
        let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
        for v in 1..=19 {
            r.version = v;
            r.define(chain_tx::versions::definition(v).unwrap());
            if let Some(entry) = chain_tx::versions::entry_params(v) {
                r.apply_params(&entry).expect("ordinary parameters");
            }
        }
        assert!(r.joint_19() && r.champion_keys());
        let joint = Params::new(r);
        let signed_at = |version, kind| {
            let mut a = key_grant(&joint, kind, 5_000_000);
            a.tx.header.rule_version = version;
            a
        };
        let run = |a: &chain_tx::envelope::Admitted| {
            let s = released_world(&joint);
            let ordinal = crate::EntryOrdinal::new();
            let env =
                Env { block: Block { height: 20, time_ms: T }, params: &joint, tdh: &NO_TDH, entry_ordinal: &ordinal };
            execute(&s, &env, a).unwrap()
        };
        // An already admitted body isolates execution ordering from signature validation.
        let before = TxOutcome::Inadmissible(Reject::header(codes::SIGNED_BEFORE_KEYS, 1));
        for version in [17, 18] {
            assert_eq!(run(&signed_at(version, 2)), before);
        }
        let mut stale = signed_at(18, 2);
        stale.tx.header.nonce = 7;
        assert_eq!(run(&stale), TxOutcome::Inadmissible(Reject::header(codes::NONCE, 7)));
        let e = executed(run(&signed_at(19, 2)));
        assert_eq!(e.code, codes::OK);
        assert!(e.diff.contains_key(&keys::champion_term_key(&C, 0)));
        let regular = executed(run(&signed_at(18, 1)));
        assert_eq!(regular.code, codes::OK);
        assert!(!regular.diff.contains_key(&keys::champion_term_key(&C, 0)));
        let mut ordinary = signed_at(18, 2);
        ordinary.tx.header.principal = N;
        ordinary.tx.header.key_id = address_word(&R);
        assert_eq!(executed(run(&ordinary)).code, codes::OK);
    }

    #[test]
    fn a_key_grant_signed_before_18() {
        let (p17, p18) = rule_sets();
        let run = |p: &Params, a: &chain_tx::envelope::Admitted| {
            let s = released_world(p);
            let ordinal = crate::EntryOrdinal::new();
            let env = Env { block: Block { height: 20, time_ms: T }, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
            execute(&s, &env, a).unwrap()
        };
        let signed_at = |p: &Params, version: u32, key_type: u8| {
            let mut a = key_grant(p, key_type, 5_000_000);
            a.tx.header.rule_version = version;
            a
        };
        let before = TxOutcome::Inadmissible(Reject::header(codes::SIGNED_BEFORE_KEYS, 1));
        assert_eq!(Reject::header(codes::SIGNED_BEFORE_KEYS, 1).detail, 0x0101_0000);
        for version in [16, chain_tx::champions::RULE_VERSION] {
            assert_eq!(run(&p18, &signed_at(&p18, version, 2)), before, "named {version}");
        }
        let e = executed(run(&p18, &signed_at(&p18, 18, 2)));
        assert_eq!(e.code, codes::OK);
        assert!(e.diff.contains_key(&keys::champion_term_key(&C, 0)));
        assert_eq!(executed(run(&p18, &signed_at(&p18, 17, 1))).code, codes::OK, "key type 1");
        let mut at_n = signed_at(&p18, 17, 2);
        at_n.tx.header.principal = N;
        at_n.tx.header.key_id = address_word(&R);
        assert_eq!(executed(run(&p18, &at_n)).code, codes::OK, "at N, no champion");
        let mut wrong = signed_at(&p18, 17, 2);
        wrong.tx.header.nonce = 7;
        assert_eq!(run(&p18, &wrong), TxOutcome::Inadmissible(Reject::header(codes::NONCE, 7)), "the nonce first");
        assert_eq!(executed(run(&p17, &signed_at(&p17, 16, 2))).code, codes::OK, "under 17's rule set");
    }

    /// Step 9's order at a champion's key (rule version 18), each with two
    /// faults, the first reported:
    /// (a) K2 signs PROFILE_REPLACE, which its grant doesn't list: the
    ///     session key's check 3 (0x0208, header field 5) before the one-key
    ///     rule; with the operation listed, TERM_CLOSED alone;
    /// (b) W signs a key-type-2 grant at C named 17, C and W holding
    ///     nothing: SIGNED_BEFORE_KEYS before fee coverage; named 18, fee
    ///     coverage alone (0x0305, the payer's balance, detail 0);
    /// (c) K2 signs with a fee mode 2 sponsor entry (item 2) whose address
    ///     is a champion's wallet: the one-key rule before the signer rule
    ///     (0x3152); signed by K, the signer rule alone. It runs through
    ///     `signer_rule_in_order`, which admission and execution both run,
    ///     through execution with a fee step, where signer resolution comes
    ///     before the sponsor's (`fees::sponsor::resolve`), and through
    ///     admission from signed bytes, the keys and the sponsor signing.
    #[test]
    fn step9_order_at_a_champions_key() {
        use crate::fees::{BlockFees, FeeRules, FeeStep};
        use chain_tx::envelope::SignedTx;
        use chain_tx::header::{SigEntry, ROLE_SPONSOR};
        use chain_tx::ops::code::{PROFILE_REPLACE, RATING_SET};
        use chain_tx::sig::Native;
        use chain_tx::testing::{SessionKey, Wallet};
        let (_, p18) = rule_sets();
        let closed = Reject::header(codes::TERM_CLOSED, 4);
        // (a)
        let unlisted = Reject::header(codes::OP_NOT_GRANTED, 5);
        assert_eq!(run_key(&p18, &[RATING_SET], K2, G2, 5_000_000), TxOutcome::Inadmissible(unlisted));
        assert_eq!(run_key(&p18, &[PROFILE_REPLACE], K2, G2, 5_000_000), TxOutcome::Inadmissible(closed));
        // (b)
        let mut s = released_world(&p18);
        for (kind, id) in [(HolderKind::Principal, C), (HolderKind::Address, address_word(&W))] {
            put(&mut s, &keys::balance(kind, &id, &p18.currency_asset), &Balance { amount: 0 }).unwrap();
        }
        let fee_rules = FeeRules::v1();
        let block = BlockFees {
            fee_rules: &fee_rules,
            base_fees: fee_rules.first_base_fees(),
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let charged = |version: u32| {
            let mut a = key_grant(&p18, 2, 1_000_000);
            a.tx.header.rule_version = version;
            a.tx.header.max_fee = 40 * E18;
            a.size = 300;
            let fee = FeeStep::new(&block, true, &p18.rules);
            let ordinal = crate::EntryOrdinal::new();
            let env =
                Env { block: Block { height: 20, time_ms: T }, params: &p18, tdh: &NO_TDH, entry_ordinal: &ordinal };
            crate::tx::execute_charged(&s, &env, &a, &[], &fee).unwrap()
        };
        let before = Reject::header(codes::SIGNED_BEFORE_KEYS, 1);
        assert_eq!(charged(chain_tx::champions::RULE_VERSION), TxOutcome::Inadmissible(before));
        assert_eq!(charged(18), TxOutcome::Inadmissible(Reject::new(codes::FEE_UNCOVERED)));
        // (c), through the rule's order and through execution.
        let s = keys_world(&p18, &[PROFILE_REPLACE]);
        let pr = typed::get::<crate::typed::Principal, _>(&s, &keys::principal(&C)).unwrap();
        let ordinal = crate::EntryOrdinal::new();
        let env = Env { block: Block { height: 20, time_ms: T }, params: &p18, tdh: &NO_TDH, entry_ordinal: &ordinal };
        let signer = Reject::signatures(codes::CHAMPION_SIGNER, 2);
        for (key, grant, first) in [(K2, G2, closed), (K, G, signer)] {
            let mut a = by_key(&p18, key, grant, 5_000_000);
            a.tx.header.fee_mode = 2;
            a.tx.header.sponsor_ref = address_word(&W);
            a.tx.signatures.push(SigEntry { role: ROLE_SPONSOR, key_type: 1, sig: vec![], proof: vec![] });
            let in_order = crate::champions::signer_rule_in_order(&s, &p18.rules, &a, Some(&pr), &[], &[], &[], T);
            assert_eq!(in_order, Err(crate::Fail::Rule(first)));
            a.size = 300;
            let fee = FeeStep::new(&block, true, &p18.rules);
            let out = crate::tx::execute_charged(&s, &env, &a, &[], &fee).unwrap();
            assert_eq!(out, TxOutcome::Inadmissible(first), "in execution");
        }
        // (c), through admission, the keys and the sponsor signing.
        let k = SessionKey::from_seed(b"one key: C's term 0 key");
        let k2 = SessionKey::from_seed(b"one key: C's other key");
        let sponsor = Wallet::from_seed(b"one key: a champion's wallet as the sponsor");
        let mut s = released_world(&p18);
        add_key(&mut s, k.key_id(), k.public_key().to_vec(), G, &[PROFILE_REPLACE]);
        add_key(&mut s, k2.key_id(), k2.public_key().to_vec(), G2, &[PROFILE_REPLACE]);
        let tk = typed::ChampionTermKey { key_id: k.key_id(), grant_id: G, time_ms: T };
        put(&mut s, &keys::champion_term_key(&C, 0), &tk).unwrap();
        crate::champions::mark_wallet(&mut s, &sponsor.address()).unwrap();
        let admitted_at = |key: &SessionKey, grant: B32| {
            let header = TxHeader {
                rule_version: p18.rules.version,
                principal: C,
                key_type: 2,
                key_id: key.key_id(),
                auth_ref: grant,
                not_before: T - 1_000,
                expires_at: T + 60_000,
                fee_mode: 2,
                sponsor_ref: address_word(&sponsor.address()),
                max_fee: E18 / 2,
                max_work: 5_000_000,
                ..TxHeader::default()
            };
            let op = profile();
            let mut tx = SignedTx {
                network_id: p18.rules.network_id,
                header,
                op_type: op.code(),
                op_version: op.version(),
                body: op.to_value(),
                signatures: vec![],
            };
            let id = tx.tx_id().unwrap();
            let digest = chain_tx::sponsor::approval_digest(&p18.rules.network_id, &id, E18 / 2);
            let approval =
                SigEntry { role: ROLE_SPONSOR, key_type: 1, sig: sponsor.sign(&digest).to_vec(), proof: vec![] };
            tx.signatures = vec![key.entry(&id), approval];
            let block = Block { height: 20, time_ms: T };
            match crate::tx::admit_signed_at(&s, &tx.encode().unwrap(), &p18.rules, &block, &Native) {
                Err(crate::Fail::Rule(r)) => Some(r),
                _ => None,
            }
        };
        assert_eq!(admitted_at(&k2, G2), Some(closed));
        assert_eq!(admitted_at(&k, G), Some(signer));
    }

    /// The champion checks come after the sponsor part and before the
    /// nonce: a frozen champion's transaction with a wrong nonce is refused
    /// as frozen.
    #[test]
    fn the_champion_checks_before_the_nonce() {
        let p = params(true);
        let mut s = world(&p, &record(), -1);
        assert_eq!(run(&mut s, &p, 7, E18), TxOutcome::Inadmissible(Reject::new(codes::CHAMPION_FROZEN)));
        let mut s = world(&p, &record(), 0);
        assert_eq!(run(&mut s, &p, 7, E18), TxOutcome::Inadmissible(Reject::header(codes::NONCE, 7)));
    }

    /// A champion's wallet as a joiner, a fee mode 2 sponsor, a co-signer, a
    /// merge source or a new signer is refused at step 9, CHAMPION_SIGNER
    /// naming its signature item, the first in list order; as entry 0 it is
    /// the champion's own transaction. An entry the rule can't place is
    /// refused too, SIGNATURE_LIST.
    #[test]
    fn a_champions_wallet_in_another_role() {
        use chain_tx::header::{SigEntry, ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE, ROLE_SIGNER, ROLE_SPONSOR};
        use chain_tx::ops::IdentityJoin;
        use chain_tx::wallet_rules::ROLE_NEW_SIGNER;
        let p = params(true);
        let s = world(&p, &record(), 0);
        let a = transfer(&p, 0, 1);
        let entry = |role| SigEntry { role, key_type: 1, sig: vec![], proof: vec![] };
        let refused = |item| Err(crate::Fail::Rule(Reject::signatures(codes::CHAMPION_SIGNER, item)));
        let mut cosigned = a.clone();
        cosigned.tx.signatures.extend([entry(ROLE_COSIGNER), entry(ROLE_COSIGNER)]);
        assert_eq!(crate::champions::signer_rule(&s, &p.rules, &cosigned, &[R, R], &[], &[]), Ok(()));
        assert_eq!(crate::champions::signer_rule(&s, &p.rules, &cosigned, &[R, W], &[], &[]), refused(3));
        let mut sponsored = a.clone();
        sponsored.tx.header.fee_mode = 2;
        sponsored.tx.header.sponsor_ref = address_word(&W);
        sponsored.tx.signatures.push(entry(ROLE_SPONSOR));
        assert_eq!(crate::champions::signer_rule(&s, &p.rules, &sponsored, &[], &[], &[]), refused(2));
        let mut both = sponsored.clone();
        both.tx.signatures.push(entry(ROLE_COSIGNER));
        assert_eq!(crate::champions::signer_rule(&s, &p.rules, &both, &[W], &[], &[]), refused(2), "in list order");
        let mut not_w = both.clone();
        not_w.tx.header.sponsor_ref = address_word(&R);
        assert_eq!(
            crate::champions::signer_rule(&s, &p.rules, &not_w, &[W], &[], &[]),
            refused(3),
            "then the co-signer"
        );
        // A merge source, a co-signer here.
        let mut merged = a.clone();
        merged.tx.signatures.extend([entry(ROLE_COSIGNER), entry(ROLE_MERGE_SOURCE)]);
        assert_eq!(crate::champions::signer_rule(&s, &p.rules, &merged, &[R, W], &[], &[]), refused(3));
        // IDENTITY_JOIN's joiner, the body's wallet.
        let mut joined = a.clone();
        joined.op = Op::IdentityJoin(IdentityJoin { wallet: W });
        joined.tx.signatures.push(entry(ROLE_JOINER));
        assert_eq!(crate::champions::signer_rule(&s, &p.rules, &joined, &[], &[], &[]), refused(2));
        joined.op = Op::IdentityJoin(IdentityJoin { wallet: R });
        assert_eq!(crate::champions::signer_rule(&s, &p.rules, &joined, &[], &[], &[]), Ok(()));
        // A NEW_SIGNER at its own item, after the co-signers: its key address
        // from `new_signers`, in list order.
        let o = [0x79; 20];
        let rule = |x: &chain_tx::envelope::Admitted, cos: &[[u8; 20]], news: &[[u8; 20]]| {
            crate::champions::signer_rule(&s, &p.rules, x, cos, news, &[])
        };
        let mut news = a.clone();
        news.tx.signatures.extend([entry(ROLE_COSIGNER), entry(ROLE_NEW_SIGNER), entry(ROLE_NEW_SIGNER)]);
        assert_eq!(rule(&news, &[R], &[o, R]), Ok(()));
        assert_eq!(rule(&news, &[R], &[o, W]), refused(4));
        assert_eq!(rule(&news, &[R], &[W, o]), refused(3));
        assert_eq!(rule(&news, &[W], &[W, o]), refused(2), "the co-signer first, in list order");
        // Fail closed: an entry the rule can't give an address, or an address
        // beyond the list's entries, is refused, never passed.
        let list = |item| Err(crate::Fail::Rule(Reject::signatures(codes::SIGNATURE_LIST, item)));
        assert_eq!(rule(&news, &[R], &[o]), list(4), "a NEW_SIGNER with no address");
        assert_eq!(rule(&news, &[], &[o, R]), list(2), "a co-signer with no address");
        assert_eq!(rule(&news, &[R], &[o, R, R]), list(0), "an address beyond the list");
        assert_eq!(rule(&news, &[R, R], &[o, R]), list(0), "a co-signer's address beyond the list");
        let mut stray = a.clone();
        stray.tx.signatures.push(entry(ROLE_JOINER));
        assert_eq!(rule(&stray, &[], &[]), list(2), "a JOINER off IDENTITY_JOIN");
        let mut unsponsored = a.clone();
        unsponsored.tx.signatures.push(entry(ROLE_SPONSOR));
        assert_eq!(rule(&unsponsored, &[], &[]), list(2), "a SPONSOR with no fee mode 2 sponsor");
        let mut unknown = a.clone();
        unknown.tx.signatures.push(entry(3));
        assert_eq!(rule(&unknown, &[], &[]), list(2), "a role no rule opens");
        unknown.tx.signatures[1].role = ROLE_SIGNER;
        assert_eq!(rule(&unknown, &[], &[]), list(2), "a second SIGNER");
        let w = crate::champions::of_tx(&s, &p.rules, &a).unwrap().unwrap();
        assert_eq!((w.champion, w.wallet, w.via_wallet), (C, W, true));
        // None of it below the champions' rule version.
        let before = params(false);
        assert_eq!(crate::champions::signer_rule(&s, &before.rules, &both, &[W], &[], &[]), Ok(()));
        assert_eq!(crate::champions::signer_rule(&s, &before.rules, &news, &[R], &[o, W], &[]), Ok(()));
        assert_eq!(crate::champions::signer_rule(&s, &before.rules, &unknown, &[], &[], &[]), Ok(()));
        assert_eq!(crate::champions::of_tx(&s, &before.rules, &a), Ok(None));
    }

    /// From rule version 17, where co-signing opens role 8
    /// (`Rules::wallet_cosign_open`), the rule reads each WALLET_COSIGNER
    /// entry by its key address at its own item, in list order after the
    /// co-signers: a champion's wallet there is refused, CHAMPION_SIGNER
    /// naming the entry, and the wallet the entry signs for is not read.
    /// It fails closed as for every other role. Below that rule set a
    /// role-8 entry is a role no rule opens, SIGNATURE_LIST.
    #[test]
    fn a_role_8_key_that_is_a_champions_wallet() {
        use chain_tx::header::{SigEntry, ROLE_COSIGNER};
        let p = params(true);
        let r17 = chain_tx::cosign::opened(p.rules.clone(), 17);
        assert!(r17.champions() && r17.wallet_cosign_open() && !p.rules.wallet_cosign_open());
        let s = world(&p, &record(), 0);
        let entry = |role| SigEntry { role, key_type: 1, sig: vec![], proof: vec![] };
        let refused = |item| Err(crate::Fail::Rule(Reject::signatures(codes::CHAMPION_SIGNER, item)));
        let list = |item| Err(crate::Fail::Rule(Reject::signatures(codes::SIGNATURE_LIST, item)));
        let o = [0x79; 20];
        let mut x = transfer(&p, 0, 1);
        let role8 = chain_tx::cosign::ROLE;
        x.tx.signatures.extend([entry(ROLE_COSIGNER), entry(role8), entry(role8)]);
        let rule = |rules: &Rules, cos: &[[u8; 20]], r8: &[([u8; 20], [u8; 20])]| {
            crate::champions::signer_rule(&s, rules, &x, cos, &[], r8)
        };
        assert_eq!(rule(&r17, &[R], &[(o, R), (o, R)]), Ok(()));
        assert_eq!(rule(&r17, &[R], &[(W, R), (W, R)]), Ok(()), "the wallet it signs for is not read");
        assert_eq!(rule(&r17, &[R], &[(o, R), (o, W)]), refused(4));
        assert_eq!(rule(&r17, &[R], &[(o, W), (o, R)]), refused(3));
        assert_eq!(rule(&r17, &[W], &[(o, W), (o, R)]), refused(2), "the co-signer first, in list order");
        assert_eq!(rule(&r17, &[R], &[(o, R)]), list(4), "a role-8 entry with no key address");
        assert_eq!(rule(&r17, &[R], &[(o, R), (o, R), (o, R)]), list(0), "a key address beyond the list");
        assert_eq!(rule(&p.rules, &[R], &[(o, R), (o, R)]), list(3), "below rule version 17");
    }

    /// The signer rule gives one code at admission (`tx::admit_signed_at`)
    /// and in execution (`tx::execute_signed`, from step 9) for one
    /// transaction, first of the wallet signers' checks. K's wallet, a
    /// champion's: as the co-signer of a transfer by E's wallet with
    /// principal zero, where E's wallet's own check refuses a co-signer
    /// with no policy; as the co-signer of E's transfer for its identity
    /// X, where X, with no policy, takes no co-signer (0x010F); and as a
    /// NEW_SIGNER of E's first POLICY_SET, where the wallet rules refuse a
    /// NEW_SIGNER entry for a proven address (0x010F). Each is
    /// CHAMPION_SIGNER naming K's entry, from both paths.
    ///
    /// The checks before the rule come first in both paths: K's wallet
    /// co-signing E's transfer for H, a HELD identity, is IDENTITY_HELD
    /// (part 1), and co-signing PROFILE_REPLACE for S, a shared account, an
    /// operation not its own, is KEY_NOT_BOUND naming header field 2. A
    /// keyType 1 session key of S with no SessionKey record, signing
    /// PROFILE_REPLACE alone, is KEY_REVOKED naming header field 4: a
    /// session key's own checks come ahead of the shared account's. This
    /// pins them ahead of the shared check only, not ahead of the rule for
    /// an identity's session key, which would take a fee mode 2 transaction
    /// through `tx::execute_charged`. The claim's 0x2101 can't be reached at
    /// 17: native membership and held transfers both turn it off. Below the
    /// champions' rule version neither path gives CHAMPION_SIGNER.
    #[test]
    fn the_signer_rule_at_admission_and_in_execution() {
        use crate::typed::{AccountPolicy, AddressBinding, BoundAt, Principal};
        use chain_tx::envelope::SignedTx;
        use chain_tx::header::{SigEntry, ROLE_COSIGNER};
        use chain_tx::ops::ProfileReplace;
        use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
        use chain_tx::sig::Native;
        use chain_tx::testing::Wallet;
        use chain_tx::wallet_rules::{WalletPolicy, ROLE_NEW_SIGNER};

        const X: B32 = [0xa9; 32];
        const H: B32 = [0xa8; 32];
        const S: B32 = [0xa7; 32];
        let e = Wallet::from_seed(b"signer rule: E's own key");
        let k = Wallet::from_seed(b"signer rule: K's wallet, a champion's");
        let b = Wallet::from_seed(b"signer rule: member b");
        let c = Wallet::from_seed(b"signer rule: member c");
        // K's wallet marked; X an identity with E its one wallet; H a HELD
        // identity; S a shared account, B its one member, as a shared
        // account always holds a policy; the identity import done.
        let world = || {
            let mut s = State::new();
            let done = IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
            put(&mut s, &keys::identity_import(), &done).unwrap();
            crate::champions::prove(&mut s, &k.address()).unwrap();
            crate::champions::mark_wallet(&mut s, &k.address()).unwrap();
            let pr = Principal { kind: 1, status: 1, wallets: 1, anchor: e.address(), ..Principal::default() };
            put(&mut s, &keys::principal(&X), &pr).unwrap();
            put(&mut s, &keys::bound_at(&X, 0), &BoundAt { address: e.address() }).unwrap();
            let binding = AddressBinding { principal_id: X, via: 1, ..Default::default() };
            put(&mut s, &keys::address_binding(&e.address()), &binding).unwrap();
            crate::champions::prove(&mut s, &e.address()).unwrap();
            let held = Principal { kind: 1, status: Principal::HELD, wallets: 1, ..Principal::default() };
            put(&mut s, &keys::principal(&H), &held).unwrap();
            let shared = Principal { kind: Principal::SHARED, status: 1, ..Principal::default() };
            put(&mut s, &keys::principal(&S), &shared).unwrap();
            let one = vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
            let members = vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(&b.address()) }];
            let policy = Policy::from_rules(members, vec![(class::MONEY, one.clone()), (class::POLICY, one)]);
            crate::policy::put(&mut s, &S, &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
            s
        };
        // Entry 0 E's, under grant `auth_ref` when it isn't zero, then the
        // co-signers, then the NEW_SIGNER entries in ascending key address
        // order, as step 8 needs them.
        let signed = |p: &Params, principal: B32, op: &Op, cos: &[&Wallet], news: &[&Wallet], auth_ref: B32| {
            let header = TxHeader {
                rule_version: p.rules.version,
                principal,
                key_type: 1,
                key_id: address_word(&e.address()),
                auth_ref,
                not_before: T - 1_000,
                expires_at: T + 60_000,
                fee_mode: 3,
                max_fee: E18 / 2,
                max_work: 5_000_000,
                ..TxHeader::default()
            };
            let mut tx = SignedTx {
                network_id: p.rules.network_id,
                header,
                op_type: op.code(),
                op_version: op.version(),
                body: op.to_value(),
                signatures: vec![],
            };
            let id = tx.tx_id().unwrap();
            let mut news = news.to_vec();
            news.sort_by_key(|w| w.address());
            tx.signatures = std::iter::once(e.entry(&id))
                .chain(cos.iter().map(|w| SigEntry { role: ROLE_COSIGNER, ..w.entry(&id) }))
                .chain(news.iter().map(|w| SigEntry { role: ROLE_NEW_SIGNER, ..w.entry(&id) }))
                .collect();
            tx.encode().unwrap()
        };
        let bytes = |p: &Params, principal: B32, op: &Op, cos: &[&Wallet], news: &[&Wallet]| {
            signed(p, principal, op, cos, news, ZERO32)
        };
        // Admission's refusal, and step 9's on the same bytes with the
        // co-signers' addresses `cos` handed on.
        let both = |s: &State, p: &Params, raw: &[u8], cos: &[[u8; 20]]| {
            let block = Block { height: 20, time_ms: T };
            let admitted = match crate::tx::admit_signed_at(s, raw, &p.rules, &block, &Native) {
                Err(crate::Fail::Rule(r)) => Some(r),
                _ => None,
            };
            let a = chain_tx::envelope::admit(raw, &p.rules).unwrap();
            let ordinal = crate::EntryOrdinal::new();
            let env = Env { block, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
            let executed = match crate::tx::execute_signed(s, &env, &a, cos) {
                Ok(TxOutcome::Inadmissible(r)) => Some(r),
                _ => None,
            };
            (admitted, executed)
        };
        let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
        let two_of_three = || vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2])];
        let member = |w: &Wallet| PolicyMember { kind: MEMBER_WALLET, id: address_word(&w.address()) };
        let first = Op::PolicySet2(WalletPolicy::from_rules(
            vec![member(&k), member(&b), member(&c)],
            vec![
                (class::MONEY, two_of_three()),
                (class::POLICY, two_of_three()),
                (class::RECOVERY, two_of_three()),
                (class::EVERYDAY, vec![m(0)]),
                (class::STOP, two_of_three()),
            ],
            100 * E18,
            7,
        ));
        let p = params(true);
        let pay = Op::BalanceTransfer(BalanceTransfer {
            asset_id: p.currency_asset,
            amount: E18,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&R),
            memo: ZERO32,
        });
        let kw = k.address();
        let mut sorted = [kw, b.address(), c.address()];
        sorted.sort();
        let at_k = sorted.iter().position(|w| *w == kw).unwrap() as u32 + 2;
        // An erase of version 1: step 6 refuses an erase of version 0.
        let profile = Op::ProfileReplace(ProfileReplace { expected_version: 1, doc_cid: vec![] });
        let signer = |item| Reject::signatures(codes::CHAMPION_SIGNER, item);
        let cases = [
            ("a co-signer, principal zero", bytes(&p, ZERO32, &pay, &[&k], &[]), vec![kw], signer(2)),
            ("a co-signer not bound to X", bytes(&p, X, &pay, &[&k], &[]), vec![kw], signer(2)),
            ("a NEW_SIGNER", bytes(&p, ZERO32, &first, &[], &[&k, &b, &c]), vec![], signer(at_k)),
            ("a co-signer for H, HELD", bytes(&p, H, &pay, &[&k], &[]), vec![kw], Reject::new(codes::IDENTITY_HELD)),
            (
                "a co-signer for S, on an operation not its own",
                bytes(&p, S, &profile, &[&k], &[]),
                vec![kw],
                Reject::header(codes::KEY_NOT_BOUND, 2),
            ),
            (
                "a session key of S, with no SessionKey record",
                signed(&p, S, &profile, &[], &[], [0x5a; 32]),
                vec![],
                Reject::header(codes::KEY_REVOKED, 4),
            ),
        ];
        let s = world();
        for (what, raw, cos, want) in &cases {
            assert_eq!(both(&s, &p, raw, cos), (Some(*want), Some(*want)), "{what}");
        }
        // The same bytes under the rule set before the champions.
        let before = params(false);
        let not_it = |r: Option<Reject>| r.is_none_or(|r| r.code != codes::CHAMPION_SIGNER);
        for (what, raw, cos, _) in &cases {
            let (admitted, executed) = both(&s, &before, raw, cos);
            assert!(not_it(admitted) && not_it(executed), "{what}, below rule version 17");
        }
    }
}
